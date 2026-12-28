//! Imports (`crates/server/src/import`) against a mock source that speaks
//! the formats' own protocols under Nexus' paths, a NuGet v3 feed at
//! `/repository/<name>/index.json` and a registry at
//! `/repository/<name>/v2/`, with Basic authentication, and the real
//! worker:
//!
//! * NuGet: bytes are identical, publish times are kept (nuget.org's
//!   `1900-01-01` is none), the password is deleted once the import
//!   completes, and a second run copies only what is new, downloading only
//!   what the feed lists no SHA-512 for; the previous request form (a Nexus
//!   server and repository) is accepted;
//! * retention does not delete what was just imported;
//! * killing the worker mid-import and starting it again resumes without
//!   duplicating anything, through a search that pages like Nexus' (its
//!   total is the page's);
//! * every conflict policy (skip, overwrite, fail) and the dry run;
//! * a version the feed unlists is unlisted in Forge, also when the feed
//!   unlists it after a first import; a listing changed in Forge is a
//!   conflict;
//! * a failed item is retried on its own (with the password again);
//!   cancelling and resuming; the preflight's refusals, also of wrong
//!   credentials for a registry whose token an earlier preflight got;
//! * an import that names its packages or images, from a source without a
//!   search or a catalog;
//! * a package or image the source lists but refuses or fails on (a 403 for
//!   a feed's versions, a 500 for a packument, a 401 for an image's tags) is
//!   a failed item, and the scan goes on with the other names;
//! * Docker: the catalog paged, a multi-platform index with its children, a
//!   cosign signature tag, and a referrer from the referrers API or, without
//!   it, through the referrers tag schema, digests kept; a tag pushed to
//!   Forge while its layers are copied is decided by what the write finds;
//! * an import stored before imports read the formats' protocols lists and
//!   resumes;
//! * with `[crypto]`, the password is sealed at rest;
//! * npm, from a mock registry at `/repository/<name>/`: a search that lists
//!   every package (as another Forge's does), paged; `/-/all` where the
//!   search lists nothing (Nexus) or refuses an empty text (Verdaccio);
//!   named packages and scopes. Bytes, publish times, dist-tags and
//!   deprecations arrive, tarballs come from the import's URL whatever
//!   host `dist.tarball` names, and are checked against `dist.integrity`
//!   (or `dist.shasum` alone). A second run downloads only what is new and
//!   moves the tags the source moved; a tag or deprecation changed in Forge
//!   is a conflict; the dry run downloads nothing.

mod common;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::{DateTime, Utc};
use common::{make_nupkg, make_nupkg_with_payload, ServerOpts, TestServer};
use forge_db::import_dao;
use forge_server::import::{ImportStop, ImportWorker};
use serde_json::{json, Value};
use sha2::Digest;

const USER: &str = "migrator";
const PASSWORD: &str = "source-secret";
const SERVER: &str = "Nexus/3.70.1-02 (OSS)";

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const OCI_EMPTY: &str = "application/vnd.oci.empty.v1+json";
const LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

fn sha256(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256(bytes))
}

fn sha512_base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(bytes))
}

// ── The mock source ─────────────────────────────────────────────────────────

/// A package version of a feed.
#[derive(Clone)]
struct Package {
    id: String,
    version: String,
    bytes: Vec<u8>,
    published: String,
    listed: bool,
    /// The registration lists the package's SHA-512 (as Forge and nuget.org
    /// do; Nexus does not).
    hash_listed: bool,
}

/// The images of a registry.
#[derive(Default)]
struct Images {
    /// image → tag → digest.
    tags: BTreeMap<String, BTreeMap<String, String>>,
    /// image → digest → (media type, bytes).
    manifests: BTreeMap<String, HashMap<String, (String, Vec<u8>)>>,
    /// image → digest → bytes.
    blobs: HashMap<String, HashMap<String, Vec<u8>>>,
}

#[derive(Default)]
struct SourceState {
    /// feed → its packages, in the order they were added.
    feeds: HashMap<String, Vec<Package>>,
    registries: HashMap<String, Images>,
    /// Feeds whose service index lists no search.
    no_search: HashSet<String>,
    /// Registries serving no catalog, and none serving the referrers API.
    no_catalog: HashSet<String>,
    no_referrers: HashSet<String>,
    /// Entries a search, catalog or tag list page holds at most.
    page_size: usize,
    /// A search reports the hits of the page it answers as its total, as
    /// Nexus does.
    page_totals: bool,
    /// `<feed>/<lower id>/<version>` served with these bytes instead.
    corrupt: HashMap<String, Vec<u8>>,
    /// Package downloads, by `<feed>/<lower id>/<version>`.
    downloads: HashMap<String, usize>,
    /// Slows every package download.
    delay: Duration,
    /// npm registries, by repository.
    npm: HashMap<String, NpmSource>,
    /// Paths (`/repository/...`) answered with this status instead, to the
    /// import's own credentials: a resource they may not read, or one the
    /// source fails on.
    refused: HashMap<String, StatusCode>,
    /// Paths (`/repository/...`) that redirect to themselves, without end.
    redirecting: HashSet<String>,
    /// Requests with the import's credentials, by path.
    hits: HashMap<String, usize>,
    /// Paths (`/repository/...`) whose next answer waits for the test: it
    /// meets the request at the barrier, and once more to let it go on.
    held: HashMap<String, Arc<tokio::sync::Barrier>>,
}

/// A version of an npm package at a mock registry.
#[derive(Clone)]
struct NpmVersion {
    bytes: Vec<u8>,
    published: Option<String>,
    deprecated: Option<String>,
    /// The packument lists `dist.integrity` (old packages have only
    /// `dist.shasum`).
    integrity: bool,
    /// The packument lists `dist.shasum`.
    shasum: bool,
}

/// How a mock registry's search answers a search for every package (an
/// empty `text`).
#[derive(Clone, Copy, Default, PartialEq)]
enum NpmSearch {
    /// Every package, scoped ones with their scope (another Forge).
    #[default]
    Lists,
    /// Nothing; and a search with a text names a scoped package without its
    /// scope (Nexus 3.70).
    Nothing,
    /// 400: a text is required (Verdaccio).
    Refused,
}

#[derive(Default)]
struct NpmSource {
    /// name → version → version.
    packages: BTreeMap<String, BTreeMap<String, NpmVersion>>,
    /// name → dist-tag → version.
    tags: BTreeMap<String, BTreeMap<String, String>>,
    search: NpmSearch,
    /// Serves `/-/all`.
    all: bool,
    /// Bytes `/-/all` holds besides its packages.
    all_padding: usize,
}

#[derive(Clone)]
struct Source {
    url: String,
    state: Arc<Mutex<SourceState>>,
}

impl Source {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(SourceState {
            page_size: 2,
            ..Default::default()
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .fallback(serve)
            .with_state((state.clone(), url.clone()));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Source { url, state }
    }

    fn with<R>(&self, f: impl FnOnce(&mut SourceState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    /// The service index of the feed `name`.
    fn feed_url(&self, name: &str) -> String {
        format!("{}/repository/{name}/index.json", self.url)
    }

    /// The registry API of `name`.
    fn registry_url(&self, name: &str) -> String {
        format!("{}/repository/{name}", self.url)
    }

    /// Add (or replace) a package version.
    fn nuget(&self, feed: &str, id: &str, version: &str, bytes: Vec<u8>, published: &str) {
        self.package(
            feed,
            Package {
                id: id.into(),
                version: version.into(),
                bytes,
                published: published.into(),
                listed: true,
                hash_listed: true,
            },
        );
    }

    fn package(&self, feed: &str, package: Package) {
        self.with(|s| {
            let list = s.feeds.entry(feed.into()).or_default();
            list.retain(|p| !(p.id == package.id && p.version == package.version));
            list.push(package);
        });
    }

    fn downloads(&self, feed: &str, id: &str, version: &str) -> usize {
        self.with(|s| {
            s.downloads
                .get(&format!("{feed}/{}/{version}", id.to_lowercase()))
                .copied()
                .unwrap_or(0)
        })
    }

    fn blob(&self, registry: &str, image: &str, bytes: &[u8]) {
        self.with(|s| {
            s.registries
                .entry(registry.into())
                .or_default()
                .blobs
                .entry(image.into())
                .or_default()
                .insert(digest(bytes), bytes.to_vec());
        });
    }

    /// A manifest pushed by digest.
    fn manifest(&self, registry: &str, image: &str, media_type: &str, bytes: &[u8]) {
        self.with(|s| {
            s.registries
                .entry(registry.into())
                .or_default()
                .manifests
                .entry(image.into())
                .or_default()
                .insert(digest(bytes), (media_type.into(), bytes.to_vec()));
        });
    }

    /// A manifest pushed by tag.
    fn tag(&self, registry: &str, image: &str, tag: &str, media_type: &str, bytes: &[u8]) {
        self.manifest(registry, image, media_type, bytes);
        self.with(|s| {
            s.registries
                .entry(registry.into())
                .or_default()
                .tags
                .entry(image.into())
                .or_default()
                .insert(tag.into(), digest(bytes));
        });
    }
}

/// `items` after `last`, at most `n` (and the page size), and whether more
/// follow.
fn page_after<'a>(
    items: impl Iterator<Item = &'a String>,
    query: &HashMap<String, String>,
    page_size: usize,
) -> (Vec<String>, bool) {
    let n = query
        .get("n")
        .and_then(|n| n.parse().ok())
        .unwrap_or(usize::MAX)
        .min(page_size);
    let mut after: Vec<String> = items
        .filter(|item| {
            query
                .get("last")
                .is_none_or(|last| item.as_str() > last.as_str())
        })
        .cloned()
        .collect();
    after.sort();
    let more = after.len() > n;
    after.truncate(n);
    (after, more)
}

/// The `Link` to the page after `listed` of a listing at `path`.
fn next_link(path: &str, listed: &[String], more: bool, n: usize) -> Option<HeaderValue> {
    let last = listed.last().filter(|_| more)?;
    let last: String = url::form_urlencoded::byte_serialize(last.as_bytes()).collect();
    HeaderValue::from_str(&format!("<{path}?n={n}&last={last}>; rel=\"next\"")).ok()
}

fn json_response(body: Value) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn serve(
    State((state, base)): State<(Arc<Mutex<SourceState>>, String)>,
    req: Request,
) -> Response {
    let mut response = answer(&state, &base, req).await;
    response
        .headers_mut()
        .insert(header::SERVER, HeaderValue::from_static(SERVER));
    response
}

async fn answer(state: &Mutex<SourceState>, base: &str, req: Request) -> Response {
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASSWORD}"))
    );
    if req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(expected.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"Source\"")],
        )
            .into_response();
    }
    let path = req.uri().path().to_string();
    let held = state.lock().unwrap().held.remove(&path);
    if let Some(barrier) = held {
        barrier.wait().await;
        barrier.wait().await;
    }
    {
        let mut s = state.lock().unwrap();
        *s.hits.entry(path.clone()).or_default() += 1;
        if let Some(status) = s.refused.get(&path) {
            return status.into_response();
        }
        if s.redirecting.contains(&path) {
            return (StatusCode::FOUND, [(header::LOCATION, path)]).into_response();
        }
    }
    let query: HashMap<String, String> =
        url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let Some(rest) = path.strip_prefix("/repository/") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (repo, inner) = rest.split_once('/').unwrap_or((rest, ""));
    if state.lock().unwrap().npm.contains_key(repo) {
        return npm_registry(state, repo, inner, &query);
    }
    if let Some(api) = inner.strip_prefix("v2/") {
        return registry(state, repo, api, &query);
    }
    let feed_base = format!("{base}/repository/{repo}");
    let delay = state.lock().unwrap().delay;
    if inner.ends_with(".nupkg") {
        tokio::time::sleep(delay).await;
    }
    let mut s = state.lock().unwrap();
    let Some(packages) = s.feeds.get(repo).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let lower_ids: Vec<String> = {
        let mut ids: Vec<String> = Vec::new();
        for p in &packages {
            if !ids.iter().any(|id| id.eq_ignore_ascii_case(&p.id)) {
                ids.push(p.id.clone());
            }
        }
        ids
    };
    match inner {
        "index.json" => {
            let mut resources = vec![
                json!({"@id": format!("{feed_base}/flat/"), "@type": "PackageBaseAddress/3.0.0"}),
                json!({"@id": format!("{feed_base}/registration/"), "@type": "RegistrationsBaseUrl/3.6.0"}),
            ];
            if !s.no_search.contains(repo) {
                resources.push(
                    json!({"@id": format!("{feed_base}/query"), "@type": "SearchQueryService/3.5.0"}),
                );
            }
            json_response(json!({"version": "3.0.0", "resources": resources}))
        }
        "query" if !s.no_search.contains(repo) => {
            // A search finds a package by its listed versions.
            let found: Vec<&String> = lower_ids
                .iter()
                .filter(|id| {
                    packages
                        .iter()
                        .any(|p| p.listed && p.id.eq_ignore_ascii_case(id))
                })
                .collect();
            let skip: usize = query.get("skip").and_then(|v| v.parse().ok()).unwrap_or(0);
            let take: usize = query.get("take").and_then(|v| v.parse().ok()).unwrap_or(20);
            let data: Vec<Value> = found
                .iter()
                .skip(skip)
                .take(take.min(s.page_size))
                .map(|id| {
                    let versions: Vec<Value> = packages
                        .iter()
                        .filter(|p| p.listed && p.id.eq_ignore_ascii_case(id))
                        .map(|p| json!({"version": p.version}))
                        .collect();
                    json!({"id": id, "version": versions.last().unwrap()["version"], "versions": versions})
                })
                .collect();
            let total = if s.page_totals {
                data.len()
            } else {
                found.len()
            };
            json_response(json!({"totalHits": total, "data": data}))
        }
        _ => {
            let parts: Vec<&str> = inner.split('/').collect();
            let of = |lower: &str| -> Vec<&Package> {
                packages
                    .iter()
                    .filter(|p| p.id.to_lowercase() == lower)
                    .collect()
            };
            match parts.as_slice() {
                ["flat", lower, "index.json"] => {
                    let versions: Vec<String> =
                        of(lower).iter().map(|p| p.version.to_lowercase()).collect();
                    if versions.is_empty() {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    json_response(json!({"versions": versions}))
                }
                ["flat", lower, version, file] if *file == format!("{lower}.{version}.nupkg") => {
                    let Some(package) = of(lower)
                        .into_iter()
                        .find(|p| p.version.eq_ignore_ascii_case(version))
                    else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    let key = format!("{repo}/{lower}/{version}");
                    *s.downloads.entry(key.clone()).or_default() += 1;
                    s.corrupt
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| package.bytes.clone())
                        .into_response()
                }
                ["registration", lower, "index.json"] => {
                    let leaves: Vec<Value> = of(lower)
                        .iter()
                        .map(|p| {
                            let mut entry = json!({
                                "id": p.id, "version": p.version,
                                "published": p.published, "listed": p.listed,
                            });
                            if p.hash_listed {
                                entry["packageHash"] = json!(sha512_base64(&p.bytes));
                                entry["packageHashAlgorithm"] = json!("SHA512");
                            }
                            json!({"catalogEntry": entry})
                        })
                        .collect();
                    if leaves.is_empty() {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    json_response(
                        json!({"count": 1, "items": [{"count": leaves.len(), "items": leaves}]}),
                    )
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }
}

/// The registry API of `repo`, at `/repository/<repo>/v2/<api>`.
fn registry(
    state: &Mutex<SourceState>,
    repo: &str,
    api: &str,
    query: &HashMap<String, String>,
) -> Response {
    let s = state.lock().unwrap();
    let Some(images) = s.registries.get(repo) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let prefix = format!("/repository/{repo}/v2");
    if api.is_empty() {
        return json_response(json!({}));
    }
    if api == "_catalog" {
        if s.no_catalog.contains(repo) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let names: Vec<String> = images
            .manifests
            .keys()
            .filter(|image| images.tags.contains_key(*image))
            .cloned()
            .collect();
        let (listed, more) = page_after(names.iter(), query, s.page_size);
        let mut response = json_response(json!({"repositories": listed}));
        if let Some(link) = next_link(&format!("{prefix}/_catalog"), &listed, more, s.page_size) {
            response.headers_mut().insert(header::LINK, link);
        }
        return response;
    }
    if let Some(image) = api.strip_suffix("/tags/list") {
        let Some(tags) = images.tags.get(image) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let (listed, more) = page_after(tags.keys(), query, s.page_size);
        let mut response = json_response(json!({"name": image, "tags": listed}));
        if let Some(link) = next_link(
            &format!("{prefix}/{image}/tags/list"),
            &listed,
            more,
            s.page_size,
        ) {
            response.headers_mut().insert(header::LINK, link);
        }
        return response;
    }
    if let Some((image, subject)) = api.split_once("/referrers/") {
        if s.no_referrers.contains(repo) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let manifests: Vec<Value> = images
            .manifests
            .get(image)
            .into_iter()
            .flatten()
            .filter_map(|(d, (media_type, bytes))| {
                let parsed: Value = serde_json::from_slice(bytes).ok()?;
                (parsed["subject"]["digest"] == subject).then(|| {
                    json!({
                        "mediaType": media_type, "digest": d, "size": bytes.len(),
                        "artifactType": parsed.get("artifactType").cloned().unwrap_or(json!(OCI_EMPTY)),
                    })
                })
            })
            .collect();
        return (
            [(header::CONTENT_TYPE, OCI_INDEX)],
            json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": manifests}).to_string(),
        )
            .into_response();
    }
    if let Some((image, reference)) = api.split_once("/manifests/") {
        let d = images
            .tags
            .get(image)
            .and_then(|tags| tags.get(reference))
            .cloned()
            .unwrap_or_else(|| reference.to_string());
        return match images.manifests.get(image).and_then(|m| m.get(&d)) {
            Some((media_type, bytes)) => (
                [
                    (header::CONTENT_TYPE, media_type.clone()),
                    (
                        header::HeaderName::from_static("docker-content-digest"),
                        d.clone(),
                    ),
                ],
                bytes.clone(),
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if let Some((image, d)) = api.split_once("/blobs/") {
        return match images.blobs.get(image).and_then(|b| b.get(d)) {
            Some(bytes) => bytes.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

/// The host the mock registries' packuments name tarballs on, as a Nexus
/// configured with a base URL clients use names its own: the import does
/// not reach it.
const NPM_TARBALL_HOST: &str = "http://npm.internal.invalid";

/// An npm registry at `/repository/<repo>/<inner>`.
fn npm_registry(
    state: &Mutex<SourceState>,
    repo: &str,
    inner: &str,
    query: &HashMap<String, String>,
) -> Response {
    let mut s = state.lock().unwrap();
    let page_size = s.page_size;
    let registry = &s.npm[repo];
    match inner {
        "-/ping" => return json_response(json!({})),
        "-/all" if registry.all => {
            let mut all = serde_json::Map::new();
            all.insert("_updated".into(), json!(1));
            if registry.all_padding > 0 {
                all.insert("_padding".into(), json!("x".repeat(registry.all_padding)));
            }
            for (name, versions) in &registry.packages {
                let tags = registry.tags.get(name).cloned().unwrap_or_default();
                all.insert(
                    name.clone(),
                    json!({"name": name, "dist-tags": tags, "versions": versions.keys().map(|v| (v.clone(), json!("latest"))).collect::<serde_json::Map<_, _>>()}),
                );
            }
            return json_response(Value::Object(all));
        }
        "-/v1/search" => {
            let text = query.get("text").cloned().unwrap_or_default();
            if text.is_empty() && registry.search == NpmSearch::Refused {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({"error": "'text' query parameter is required"}).to_string(),
                )
                    .into_response();
            }
            let found: Vec<&String> = registry
                .packages
                .keys()
                .filter(|name| match registry.search {
                    NpmSearch::Nothing if text.is_empty() => false,
                    _ => name.contains(text.as_str()),
                })
                .collect();
            let from: usize = query.get("from").and_then(|v| v.parse().ok()).unwrap_or(0);
            let size: usize = query.get("size").and_then(|v| v.parse().ok()).unwrap_or(20);
            let objects: Vec<Value> = found
                .iter()
                .skip(from)
                .take(size.min(page_size))
                .map(|name| match registry.search {
                    // Nexus: the name without its scope, and no scope.
                    NpmSearch::Nothing => {
                        json!({"package": {"name": name.rsplit('/').next().unwrap(), "version": "1.0.0"}})
                    }
                    _ => {
                        let scope = name
                            .strip_prefix('@')
                            .and_then(|n| n.split_once('/'))
                            .map_or("unscoped", |(scope, _)| scope);
                        json!({"package": {"name": name, "scope": scope, "version": "1.0.0"}})
                    }
                })
                .collect();
            return json_response(json!({"objects": objects, "total": found.len()}));
        }
        _ => {}
    }
    // A tarball, `<name>/-/<file>`.
    if let Some((name, file)) = inner.split_once("/-/") {
        let unscoped = name.rsplit('/').next().unwrap();
        let Some(version) = file
            .strip_suffix(".tgz")
            .and_then(|f| f.strip_prefix(unscoped))
            .and_then(|f| f.strip_prefix('-'))
        else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some(found) = registry
            .packages
            .get(name)
            .and_then(|versions| versions.get(version))
        else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let bytes = found.bytes.clone();
        let key = format!("npm/{repo}/{name}/{version}");
        *s.downloads.entry(key.clone()).or_default() += 1;
        return s
            .corrupt
            .get(&key)
            .cloned()
            .unwrap_or(bytes)
            .into_response();
    }
    // A packument, `<name>` or `@scope%2fname`.
    let name = inner.replacen("%2f", "/", 1).replacen("%2F", "/", 1);
    let Some(versions) = registry.packages.get(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let unscoped = name.rsplit('/').next().unwrap();
    let mut time = serde_json::Map::new();
    let mut objects = serde_json::Map::new();
    for (version, v) in versions {
        let digests = forge_format_npm::integrity::Digests::of(&v.bytes[..]).unwrap();
        let mut dist = json!({
            "tarball": format!("{NPM_TARBALL_HOST}/repository/{repo}/{name}/-/{unscoped}-{version}.tgz"),
        });
        if v.shasum {
            dist["shasum"] = json!(digests.sha1_hex);
        }
        if v.integrity {
            dist["integrity"] = json!(digests.integrity());
        }
        let mut object = json!({"name": name, "version": version, "readme": "# big", "dist": dist});
        if let Some(message) = &v.deprecated {
            object["deprecated"] = json!(message);
        }
        if let Some(published) = &v.published {
            time.insert(version.clone(), json!(published));
        }
        objects.insert(version.clone(), object);
    }
    json_response(json!({
        "_id": name, "name": name,
        "dist-tags": registry.tags.get(&name).cloned().unwrap_or_default(),
        "time": time,
        "versions": objects,
    }))
}

/// A gzip-compressed npm tarball of `name@version`, with `content`.
fn tgz(name: &str, version: &str, content: &str) -> Vec<u8> {
    let package_json = json!({"name": name, "version": version, "main": "index.js"}).to_string();
    forge_format_npm::tarball::build(&[
        ("package/package.json", package_json.as_bytes()),
        ("package/index.js", content.as_bytes()),
    ])
}

impl Source {
    /// The npm registry `name`, set up by `f`.
    fn npm(&self, name: &str, f: impl FnOnce(&mut NpmSource)) {
        self.with(|s| f(s.npm.entry(name.into()).or_default()));
    }

    /// Add (or replace) a version of an npm package, with its integrity.
    fn npm_version(
        &self,
        registry: &str,
        name: &str,
        version: &str,
        bytes: Vec<u8>,
        published: &str,
    ) {
        self.npm(registry, |r| {
            r.packages.entry(name.into()).or_default().insert(
                version.into(),
                NpmVersion {
                    bytes,
                    published: Some(published.into()),
                    deprecated: None,
                    integrity: true,
                    shasum: true,
                },
            );
        });
    }

    fn npm_tag(&self, registry: &str, name: &str, tag: &str, version: &str) {
        self.npm(registry, |r| {
            r.tags
                .entry(name.into())
                .or_default()
                .insert(tag.into(), version.into());
        });
    }

    /// The registry API of `name`: npm's.
    fn npm_url(&self, name: &str) -> String {
        format!("{}/repository/{name}", self.url)
    }

    /// Requests the source answered at `path`.
    fn hits(&self, path: &str) -> usize {
        self.with(|s| s.hits.get(path).copied().unwrap_or(0))
    }

    fn npm_downloads(&self, registry: &str, name: &str, version: &str) -> usize {
        self.with(|s| {
            s.downloads
                .get(&format!("npm/{registry}/{name}/{version}"))
                .copied()
                .unwrap_or(0)
        })
    }
}

// ── Forge helpers ───────────────────────────────────────────────────────────

/// A server over a database of its own, so no other test's worker runs its
/// imports.
async fn forge() -> TestServer {
    common::start_with(
        common::fresh_pool().await,
        ServerOpts {
            bootstrap_admin: Some((
                format!("admin{}@example.com", common::unique()),
                "adminpw".into(),
            )),
            ..Default::default()
        },
    )
    .await
}

async fn admin(
    srv: &TestServer,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> reqwest::Response {
    let (u, p) = srv.admin_basic();
    let mut req = srv
        .client()
        .request(method, format!("{}{path}", srv.base_url))
        .basic_auth(u, Some(p));
    if let Some(body) = body {
        req = req.json(&body);
    }
    req.send().await.unwrap()
}

async fn create_repo(srv: &TestServer, body: Value) {
    let resp = admin(
        srv,
        reqwest::Method::POST,
        "/admin/repositories",
        Some(body),
    )
    .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
}

/// Start an import into `repo`; returns its id.
async fn start(srv: &TestServer, repo: &str, body: Value) -> i64 {
    let resp = admin(
        srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports"),
        Some(body),
    )
    .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let view: Value = resp.json().await.unwrap();
    assert_eq!(view["state"], "queued");
    view["id"].as_i64().unwrap()
}

/// An import of the feed or registry at `url`, with the credentials.
fn from(url: String) -> Value {
    json!({
        "url": url,
        "username": USER,
        "password": PASSWORD,
    })
}

async fn get_import(srv: &TestServer, repo: &str, id: i64) -> Value {
    admin(
        srv,
        reqwest::Method::GET,
        &format!("/admin/repositories/{repo}/imports/{id}"),
        None,
    )
    .await
    .json()
    .await
    .unwrap()
}

/// Run the worker until the import has ended.
async fn run(srv: &TestServer, repo: &str, id: i64) -> Value {
    for _ in 0..200 {
        ImportWorker::new(srv.state.clone()).tick().await.unwrap();
        let view = get_import(srv, repo, id).await;
        if !matches!(view["state"].as_str(), Some("queued" | "running")) {
            return view;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("import {id} did not end");
}

async fn items(srv: &TestServer, repo: &str, id: i64, state: Option<&str>) -> Vec<Value> {
    let mut path = format!("/admin/repositories/{repo}/imports/{id}/items");
    if let Some(state) = state {
        path.push_str(&format!("?state={state}"));
    }
    admin(srv, reqwest::Method::GET, &path, None)
        .await
        .json()
        .await
        .unwrap()
}

async fn nupkg(srv: &TestServer, repo: &str, id: &str, version: &str) -> Option<Vec<u8>> {
    let (u, p) = srv.admin_basic();
    let lower = id.to_lowercase();
    let resp = srv
        .client()
        .get(format!(
            "{}/repository/{repo}/flat/{lower}/{version}/{lower}.{version}.nupkg",
            srv.base_url
        ))
        .basic_auth(u, Some(p))
        .send()
        .await
        .unwrap();
    (resp.status() == 200).then_some(resp.bytes().await.unwrap().to_vec())
}

/// `(created_at, last_downloaded_at)` of a version Forge holds.
async fn times(
    srv: &TestServer,
    repo: &str,
    lower: &str,
    version: &str,
) -> (DateTime<Utc>, Option<DateTime<Utc>>) {
    let row = sqlx::query!(
        r#"
        SELECT c.created_at, c.last_downloaded_at
        FROM component c JOIN repository r ON r.id = c.repository_id
        WHERE r.name = $1 AND c.name = $2 AND c.version = $3
        "#,
        repo,
        lower,
        version
    )
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    (row.created_at, row.last_downloaded_at)
}

fn repo_name(prefix: &str) -> String {
    format!("{prefix}{}", common::unique())
}

// ── NuGet ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn nuget_import_keeps_bytes_and_dates_and_a_second_run_copies_only_what_is_new() {
    let srv = forge().await;
    let source = Source::start().await;
    let core = make_nupkg("Acme.Core", "1.0.0");
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.0.0",
        core.clone(),
        "2021-03-04T05:06:07.000+00:00",
    );
    source.nuget(
        "nuget-hosted",
        "Acme.Web",
        "2.0.0",
        make_nupkg("Acme.Web", "2.0.0"),
        "2022-01-01T00:00:00.000+00:00",
    );
    // An unlisted version, with nuget.org's placeholder date.
    source.package(
        "nuget-hosted",
        Package {
            id: "Acme.Web".into(),
            version: "1.0.0-beta".into(),
            bytes: make_nupkg("Acme.Web", "1.0.0-beta"),
            published: "1900-01-01T00:00:00+00:00".into(),
            listed: false,
            hash_listed: true,
        },
    );
    // A feed that lists no checksum (Nexus).
    source.package(
        "nuget-hosted",
        Package {
            id: "Acme.Old".into(),
            version: "0.1.0".into(),
            bytes: make_nupkg("Acme.Old", "0.1.0"),
            published: "2019-05-06T07:08:09.000+00:00".into(),
            listed: true,
            hash_listed: false,
        },
    );

    let repo = repo_name("nuget-import");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let started = Utc::now();
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let queued = get_import(&srv, &repo, id).await;
    assert_eq!(queued["url"], source.feed_url("nuget-hosted"));
    assert_eq!(queued["source_server"], SERVER);
    // The search finds the three packages with a listed version.
    assert_eq!(queued["source_total"], 3);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 4, "{done}");
    assert_eq!(done["progress"]["found"], 4);
    // The password is gone once the import completed.
    assert_eq!(done["has_password"], false);
    let sealed = sqlx::query_scalar!(
        "SELECT password_enc FROM repository_import WHERE id = $1",
        id
    )
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert!(sealed.is_none());

    // Bytes and dates: the publish time is the feed's; a version without one
    // (the placeholder) is created now; each counts as downloaded at its
    // import, which the feed cannot say.
    assert_eq!(
        nupkg(&srv, &repo, "Acme.Core", "1.0.0").await.unwrap(),
        core
    );
    let (created, downloaded) = times(&srv, &repo, "acme.core", "1.0.0").await;
    assert_eq!(created.to_rfc3339(), "2021-03-04T05:06:07+00:00");
    assert!(downloaded.unwrap() >= started);
    let (created, downloaded) = times(&srv, &repo, "acme.web", "1.0.0-beta").await;
    assert!(created >= started, "{created}");
    assert!(downloaded.unwrap() >= started);
    let listed = items(&srv, &repo, id, None).await;
    let core_item = listed.iter().find(|i| i["name"] == "Acme.Core").unwrap();
    assert_eq!(core_item["published_at"], "2021-03-04T05:06:07Z");
    let beta = listed
        .iter()
        .find(|i| i["version"] == "1.0.0-beta")
        .unwrap();
    assert_eq!(beta["published_at"], Value::Null);

    // Run it again, in the request form of a Nexus server and repository,
    // after a new version appeared: only that one is copied, and nothing is
    // downloaded for what the feed lists a SHA-512 of.
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.1.0",
        make_nupkg("Acme.Core", "1.1.0"),
        "2025-01-01T00:00:00.000+00:00",
    );
    let mut legacy = from(source.url.clone());
    legacy["repository"] = json!("nuget-hosted");
    let again = start(&srv, &repo, legacy).await;
    let done = run(&srv, &repo, again).await;
    assert_eq!(done["state"], "completed");
    assert_eq!(done["url"], source.feed_url("nuget-hosted"));
    assert_eq!(done["progress"]["imported"], 1, "{done}");
    assert_eq!(done["progress"]["identical"], 4);
    assert!(nupkg(&srv, &repo, "Acme.Core", "1.1.0").await.is_some());
    assert_eq!(source.downloads("nuget-hosted", "Acme.Core", "1.0.0"), 1);
    assert_eq!(
        source.downloads("nuget-hosted", "Acme.Web", "1.0.0-beta"),
        1
    );
    assert_eq!(source.downloads("nuget-hosted", "Acme.Old", "0.1.0"), 2);
}

#[tokio::test]
async fn retention_keeps_what_was_just_imported() {
    let srv = forge().await;
    let source = Source::start().await;
    for version in ["1.0.0", "2.0.0"] {
        source.nuget(
            "nuget-hosted",
            "Acme.Core",
            version,
            make_nupkg("Acme.Core", version),
            "2019-01-01T00:00:00.000+00:00",
        );
    }
    let repo = repo_name("nuget-retained");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["progress"]["imported"], 2, "{done}");

    // Published years ago and never downloaded from Forge: without the
    // import counting as a download, 1.0.0 would go at once.
    let policy = json!({
        "version": 1, "enabled": true, "dry_run_only": false,
        "rules": [{
            "id": "stale", "action": "hard_delete", "release_type": "any",
            "criteria": {"keep_last_n": 1, "not_downloaded_for_days": 30}
        }]
    });
    let resp = admin(
        &srv,
        reqwest::Method::PUT,
        &format!("/admin/repositories/{repo}/retention"),
        Some(json!({"policy": policy})),
    )
    .await;
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let preview: Value = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/retention/preview"),
        Some(json!({})),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(preview["counts"]["evaluated"], 2, "{preview}");
    assert_eq!(preview["counts"]["deleted"], 0, "{preview}");
}

#[tokio::test]
async fn a_killed_import_resumes_without_duplicating_anything() {
    let srv = forge().await;
    let source = Source::start().await;
    for i in 0..6 {
        let id = format!("Acme.Part{i}");
        source.nuget(
            "nuget-hosted",
            &id,
            "1.0.0",
            make_nupkg(&id, "1.0.0"),
            "2021-01-01T00:00:00.000+00:00",
        );
    }
    source.with(|s| {
        s.page_size = 1;
        s.page_totals = true;
        s.delay = Duration::from_millis(300);
    });
    let repo = repo_name("nuget-resume");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let mut body = from(source.feed_url("nuget-hosted"));
    body["concurrency"] = json!(1);
    let id = start(&srv, &repo, body).await;

    // Kill the worker once a couple of packages are in.
    let worker = {
        let state = srv.state.clone();
        tokio::spawn(async move { ImportWorker::new(state).tick().await })
    };
    for _ in 0..200 {
        if get_import(&srv, &repo, id).await["progress"]["imported"].as_i64() >= Some(2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    worker.abort();
    let _ = worker.await;
    let killed = get_import(&srv, &repo, id).await;
    assert_eq!(killed["state"], "running");
    assert!(killed["progress"]["pending"].as_i64() > Some(0), "{killed}");

    // Its lease expires; the next worker takes over where it stopped.
    sqlx::query!(
        "UPDATE repository_import SET locked_until = now() - interval '1 second' WHERE id = $1",
        id
    )
    .execute(&srv.pool)
    .await
    .unwrap();
    source.with(|s| s.delay = Duration::ZERO);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["found"], 6);
    // The search reported one package a page; the walk counted them all.
    assert_eq!(done["source_total"], 6);
    assert_eq!(
        done["progress"]["imported"].as_i64().unwrap()
            + done["progress"]["identical"].as_i64().unwrap(),
        6
    );
    let versions = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM component c JOIN repository r ON r.id = c.repository_id WHERE r.name = $1"#,
        repo
    )
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert_eq!(versions, 6);
    // Every package blob is referenced once.
    let shared = sqlx::query_scalar!(
        r#"
        SELECT count(*) AS "n!" FROM blob b
        WHERE b.ref_count <> (SELECT count(*) FROM asset a WHERE a.blob_sha256 = b.sha256)
          AND EXISTS (SELECT 1 FROM asset a JOIN component c ON c.id = a.component_id
                      JOIN repository r ON r.id = c.repository_id
                      WHERE a.blob_sha256 = b.sha256 AND r.name = $1)
        "#,
        repo
    )
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert_eq!(shared, 0);
}

/// Expire the lease of the import `id`, as when the instance that ran it died.
async fn expire_lease(srv: &TestServer, id: i64) {
    let expired = sqlx::query(
        "UPDATE repository_import SET locked_until = now() - interval '1 second' \
         WHERE id = $1 AND state = 'running'",
    )
    .bind(id)
    .execute(&srv.pool)
    .await
    .unwrap();
    assert_eq!(expired.rows_affected(), 1, "import {id} is not running");
}

/// Claim the import that is due as a worker does, and die with it: its lease
/// expires. Returns the import's id.
async fn claim_and_die(srv: &TestServer) -> Option<i64> {
    let mut tx = forge_db::begin(&srv.pool).await.unwrap();
    let now = forge_db::db_now(&mut *tx).await.unwrap();
    let claimed = import_dao::claim_next(&mut tx, now, chrono::Duration::seconds(120))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (import, _) = claimed?;
    expire_lease(srv, import.id).await;
    Some(import.id)
}

#[tokio::test]
async fn an_import_whose_runs_kill_the_process_is_failed_after_three() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Lib",
        "1.0.0",
        make_nupkg("Acme.Lib", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    let repo = repo_name("nuget-deadly");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    // The import behind it in the queue.
    let next_repo = repo_name("nuget-next");
    create_repo(&srv, json!({"name": next_repo, "kind": "hosted"})).await;
    let next = start(&srv, &next_repo, from(source.feed_url("nuget-hosted"))).await;

    // The view counts each run that ended without its worker.
    for died in 0..3 {
        assert_eq!(claim_and_die(&srv).await, Some(id), "after {died} runs");
        let view = get_import(&srv, &repo, id).await;
        assert_eq!(view["state"], "running", "{view}");
        assert_eq!(view["unfinished_runs"], died, "{view}");
    }

    // The third expired lease fails it; the same claim takes the next one.
    let claimed = ImportWorker::new(srv.state.clone()).tick().await.unwrap();
    assert_eq!(claimed, Some(next));
    assert_eq!(
        get_import(&srv, &next_repo, next).await["state"],
        "completed"
    );
    let failed = get_import(&srv, &repo, id).await;
    assert_eq!(failed["state"], "failed", "{failed}");
    assert_eq!(failed["unfinished_runs"], 3);
    assert_eq!(
        failed["last_error"],
        "the import's run did not finish 3 times; the instance may have run out of memory"
    );
    assert!(failed["finished_at"].is_string(), "{failed}");
    assert_eq!(failed["has_password"], true);
    assert_eq!(claim_and_die(&srv).await, None);

    // Resumed by an administrator, it starts counting again.
    let resumed = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports/{id}/resume"),
        None,
    )
    .await;
    assert_eq!(resumed.status(), 200);
    let resumed: Value = resumed.json().await.unwrap();
    assert_eq!(resumed["unfinished_runs"], 0, "{resumed}");
    assert_eq!(claim_and_die(&srv).await, Some(id));
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["unfinished_runs"], 1);
}

#[tokio::test]
async fn an_import_being_cancelled_when_its_last_run_died_is_cancelled() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Lib",
        "1.0.0",
        make_nupkg("Acme.Lib", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    let repo = repo_name("nuget-cancel-deadly");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    for _ in 0..3 {
        assert_eq!(claim_and_die(&srv).await, Some(id));
    }
    import_dao::cancel(&srv.pool, id).await.unwrap();
    assert_eq!(claim_and_die(&srv).await, None);
    let view = get_import(&srv, &repo, id).await;
    assert_eq!(view["state"], "cancelled", "{view}");
    assert_eq!(view["last_error"], Value::Null);
    assert_eq!(view["cancel_requested"], false);
}

#[tokio::test]
async fn an_import_outlives_any_number_of_ordinary_restarts() {
    let srv = forge().await;
    let source = Source::start().await;
    for i in 0..3 {
        let id = format!("Acme.Part{i}");
        source.nuget(
            "nuget-hosted",
            &id,
            "1.0.0",
            make_nupkg(&id, "1.0.0"),
            "2021-01-01T00:00:00.000+00:00",
        );
    }
    let repo = repo_name("nuget-restarts");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    // Slow enough that no run ends before its instance is stopped.
    source.with(|s| s.delay = Duration::from_secs(30));

    for _ in 0..4 {
        let stop = ImportStop::default();
        let worker = ImportWorker::new(srv.state.clone())
            .with_stop(stop.clone())
            .spawn_loop();
        wait_for_state(&srv, &repo, id, "running").await;
        stop.stop().await;
        // Released at once: no lease to wait for, and nothing counted. The
        // stopped loop claims nothing more.
        let view = get_import(&srv, &repo, id).await;
        assert_eq!(view["state"], "queued", "{view}");
        assert_eq!(view["unfinished_runs"], 0, "{view}");
        assert!(!worker.is_finished());
        worker.abort();
    }

    // A cancel that waited for the stopped run is done with it.
    let stop = ImportStop::default();
    let worker = ImportWorker::new(srv.state.clone())
        .with_stop(stop.clone())
        .spawn_loop();
    wait_for_state(&srv, &repo, id, "running").await;
    import_dao::cancel(&srv.pool, id).await.unwrap();
    stop.stop().await;
    worker.abort();
    assert_eq!(get_import(&srv, &repo, id).await["state"], "cancelled");

    source.with(|s| s.delay = Duration::ZERO);
    let resumed = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports/{id}/resume"),
        None,
    )
    .await;
    assert_eq!(resumed.status(), 200);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 3);
}

/// Wait until the import is in `state`.
async fn wait_for_state(srv: &TestServer, repo: &str, id: i64, state: &str) {
    for _ in 0..200 {
        if get_import(srv, repo, id).await["state"] == state {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("import {id} did not become {state}");
}

#[tokio::test]
async fn conflict_policies_and_the_dry_run() {
    let srv = forge().await;
    let source = Source::start().await;
    // The feed and Forge hold different bytes for Acme.Core 1.0.0.
    let theirs = make_nupkg_with_payload("Acme.Core", "1.0.0", 64);
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.0.0",
        theirs.clone(),
        "2021-01-01T00:00:00.000+00:00",
    );
    source.nuget(
        "nuget-hosted",
        "Acme.Same",
        "1.0.0",
        make_nupkg("Acme.Same", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    source.nuget(
        "nuget-hosted",
        "Acme.New",
        "1.0.0",
        make_nupkg("Acme.New", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );

    let repo = repo_name("nuget-conflict");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let ours = make_nupkg("Acme.Core", "1.0.0");
    let token = srv.admin_token().await;
    for pkg in [ours.clone(), make_nupkg("Acme.Same", "1.0.0")] {
        let resp = srv
            .client()
            .put(format!("{}/repository/{repo}/package", srv.base_url))
            .header("X-NuGet-ApiKey", &token)
            .multipart(reqwest::multipart::Form::new().part(
                "package",
                reqwest::multipart::Part::bytes(pkg).file_name("p.nupkg"),
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
    }

    // Dry run: counted and decided from the feed's SHA-512s, nothing written,
    // nothing downloaded.
    let mut body = from(source.feed_url("nuget-hosted"));
    body["dry_run"] = json!(true);
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    let p = &done["progress"];
    assert_eq!(
        (
            p["planned"].as_i64(),
            p["identical"].as_i64(),
            p["conflict"].as_i64()
        ),
        (Some(1), Some(1), Some(1)),
        "{p}"
    );
    assert_eq!(p["bytes_copied"], 0);
    assert!(source.with(|s| s.downloads.is_empty()));
    assert!(nupkg(&srv, &repo, "Acme.New", "1.0.0").await.is_none());
    let conflicts = items(&srv, &repo, id, Some("conflict")).await;
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["name"], "Acme.Core");

    // skip: reported, Forge keeps its bytes.
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed");
    assert_eq!(done["progress"]["conflict"], 1);
    assert_eq!(done["progress"]["imported"], 1);
    assert_eq!(
        nupkg(&srv, &repo, "Acme.Core", "1.0.0").await.unwrap(),
        ours
    );

    // fail: the import fails on the conflict, and says which.
    let mut body = from(source.feed_url("nuget-hosted"));
    body["on_conflict"] = json!("fail");
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "failed");
    assert!(
        done["last_error"]
            .as_str()
            .unwrap()
            .contains("Acme.Core 1.0.0"),
        "{done}"
    );
    assert_eq!(
        done["has_password"], true,
        "a failed import keeps its password"
    );

    // overwrite: the feed's bytes replace Forge's, though the repository
    // refuses redeploys.
    let mut body = from(source.feed_url("nuget-hosted"));
    body["on_conflict"] = json!("overwrite");
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["replaced"], 1);
    assert_eq!(
        nupkg(&srv, &repo, "Acme.Core", "1.0.0").await.unwrap(),
        theirs
    );
}

/// Whether Forge lists version `version` of `lower`.
async fn is_listed(srv: &TestServer, repo: &str, lower: &str, version: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT c.listed
         FROM component c JOIN repository r ON r.id = c.repository_id
         WHERE r.name = $1 AND c.name = $2 AND c.version = $3",
    )
    .bind(repo)
    .bind(lower)
    .bind(version)
    .fetch_one(&srv.pool)
    .await
    .unwrap()
}

/// Unlist or relist a version in Forge, as an administrator would.
async fn set_listed(srv: &TestServer, repo: &str, lower: &str, version: &str, listed: bool) {
    sqlx::query(
        "UPDATE component SET listed = $4
         WHERE repository_id = (SELECT id FROM repository WHERE name = $1)
           AND name = $2 AND version = $3",
    )
    .bind(repo)
    .bind(lower)
    .bind(version)
    .bind(listed)
    .execute(&srv.pool)
    .await
    .unwrap();
}

/// Set whether the feed lists a version (keeping its bytes), with nuget.org's
/// placeholder publish time while it is unlisted.
fn list_at_source(source: &Source, id: &str, version: &str, listed: bool) {
    source.with(|s| {
        let package = s
            .feeds
            .get_mut("nuget-hosted")
            .unwrap()
            .iter_mut()
            .find(|p| p.id == id && p.version == version)
            .unwrap();
        package.listed = listed;
        if !listed {
            package.published = "1900-01-01T00:00:00+00:00".into();
        }
    });
}

#[tokio::test]
async fn nuget_versions_unlisted_at_the_source_are_unlisted_in_forge() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Lib",
        "1.0.0",
        make_nupkg("Acme.Lib", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    // Retracted at the source, with nuget.org's placeholder date.
    source.package(
        "nuget-hosted",
        Package {
            id: "Acme.Lib".into(),
            version: "2.0.0".into(),
            bytes: make_nupkg("Acme.Lib", "2.0.0"),
            published: "1900-01-01T00:00:00+00:00".into(),
            listed: false,
            hash_listed: true,
        },
    );
    // Listed with no checksum (Nexus): compared after a download.
    source.package(
        "nuget-hosted",
        Package {
            id: "Acme.Lib".into(),
            version: "3.0.0".into(),
            bytes: make_nupkg("Acme.Lib", "3.0.0"),
            published: "2022-01-01T00:00:00.000+00:00".into(),
            listed: true,
            hash_listed: false,
        },
    );

    let repo = repo_name("nuget-unlisted");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 3, "{done}");
    // The version the source unlists comes in unlisted; it is still served.
    assert!(is_listed(&srv, &repo, "acme.lib", "1.0.0").await);
    assert!(!is_listed(&srv, &repo, "acme.lib", "2.0.0").await);
    assert!(is_listed(&srv, &repo, "acme.lib", "3.0.0").await);
    assert!(nupkg(&srv, &repo, "Acme.Lib", "2.0.0").await.is_some());
    let unlisted = item_of(&srv, &repo, id, "Acme.Lib", "2.0.0").await;
    assert_eq!(unlisted["detail"], "unlisted", "{unlisted}");

    // The source unlists 1.0.0 (its SHA-512 listed) and 3.0.0 (none) after
    // the first import, and relists 2.0.0: a later run follows it.
    list_at_source(&source, "Acme.Lib", "1.0.0", false);
    list_at_source(&source, "Acme.Lib", "3.0.0", false);
    list_at_source(&source, "Acme.Lib", "2.0.0", true);
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["identical"], 3, "{done}");
    assert!(!is_listed(&srv, &repo, "acme.lib", "1.0.0").await);
    assert!(is_listed(&srv, &repo, "acme.lib", "2.0.0").await);
    assert!(!is_listed(&srv, &repo, "acme.lib", "3.0.0").await);
    for (version, said) in [
        ("1.0.0", "unlisted"),
        ("2.0.0", "relisted"),
        ("3.0.0", "unlisted"),
    ] {
        let item = item_of(&srv, &repo, id, "Acme.Lib", version).await;
        assert_eq!(item["detail"], said, "{item}");
    }

    // Nothing changed at the source: a third run changes nothing.
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["progress"]["identical"], 3, "{done}");
    assert!(items(&srv, &repo, id, None)
        .await
        .iter()
        .all(|i| i["detail"].is_null()));
}

#[tokio::test]
async fn a_listing_changed_in_forge_is_a_conflict_on_conflict_decides() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Pin",
        "1.0.0",
        make_nupkg("Acme.Pin", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    source.package(
        "nuget-hosted",
        Package {
            id: "Acme.Pin".into(),
            version: "2.0.0".into(),
            bytes: make_nupkg("Acme.Pin", "2.0.0"),
            published: "1900-01-01T00:00:00+00:00".into(),
            listed: false,
            hash_listed: true,
        },
    );
    let repo = repo_name("nuget-listing");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert!(!is_listed(&srv, &repo, "acme.pin", "2.0.0").await);

    // An administrator unlists 1.0.0 and relists 2.0.0 in Forge, otherwise
    // than the source (and the import) has them.
    set_listed(&srv, &repo, "acme.pin", "1.0.0", false).await;
    set_listed(&srv, &repo, "acme.pin", "2.0.0", true).await;

    // The dry run reports the conflicts and changes nothing.
    let mut body = from(source.feed_url("nuget-hosted"));
    body["dry_run"] = json!(true);
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["progress"]["conflict"], 2, "{done}");

    // skip: reported, Forge keeps its listing.
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["conflict"], 2, "{done}");
    let pin = item_of(&srv, &repo, id, "Acme.Pin", "1.0.0").await;
    assert_eq!(
        pin["detail"], "Forge unlists this version; the source lists it",
        "{pin}"
    );
    let pin = item_of(&srv, &repo, id, "Acme.Pin", "2.0.0").await;
    assert_eq!(
        pin["detail"], "Forge lists this version; the source unlists it",
        "{pin}"
    );
    assert!(!is_listed(&srv, &repo, "acme.pin", "1.0.0").await);
    assert!(is_listed(&srv, &repo, "acme.pin", "2.0.0").await);

    // fail: the import fails on the conflict, and says which.
    let mut body = from(source.feed_url("nuget-hosted"));
    body["on_conflict"] = json!("fail");
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "failed", "{done}");
    assert!(
        done["last_error"].as_str().unwrap().contains("Acme.Pin"),
        "{done}"
    );
    assert!(!is_listed(&srv, &repo, "acme.pin", "1.0.0").await);
    assert!(is_listed(&srv, &repo, "acme.pin", "2.0.0").await);

    // overwrite: the source's listing replaces Forge's.
    let mut body = from(source.feed_url("nuget-hosted"));
    body["on_conflict"] = json!("overwrite");
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["identical"], 2, "{done}");
    assert!(is_listed(&srv, &repo, "acme.pin", "1.0.0").await);
    assert!(!is_listed(&srv, &repo, "acme.pin", "2.0.0").await);
}

#[tokio::test]
async fn a_failed_item_is_retried_on_its_own() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Good",
        "1.0.0",
        make_nupkg("Acme.Good", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    let bad = make_nupkg("Acme.Bad", "1.0.0");
    source.nuget(
        "nuget-hosted",
        "Acme.Bad",
        "1.0.0",
        bad.clone(),
        "2021-01-01T00:00:00.000+00:00",
    );
    let mut corrupt = bad.clone();
    corrupt[10] ^= 0xff;
    source.with(|s| {
        s.corrupt
            .insert("nuget-hosted/acme.bad/1.0.0".into(), corrupt)
    });

    let repo = repo_name("nuget-retry");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed");
    assert_eq!(done["progress"]["failed"], 1);
    let failed = items(&srv, &repo, id, Some("failed")).await;
    assert!(
        failed[0]["detail"]
            .as_str()
            .unwrap()
            .contains("does not match the SHA-512 the feed lists"),
        "{failed:?}"
    );
    assert!(nupkg(&srv, &repo, "Acme.Bad", "1.0.0").await.is_none());

    // The completed import no longer holds the password.
    source.with(|s| s.corrupt.clear());
    let resume_path = format!("/admin/repositories/{repo}/imports/{id}/resume");
    let resume = |body: Value| admin(&srv, reqwest::Method::POST, &resume_path, Some(body));
    assert_eq!(resume(json!({"retry_failed": true})).await.status(), 400);
    assert_eq!(resume(json!({})).await.status(), 400, "nothing to resume");
    let resp = resume(json!({"retry_failed": true, "password": PASSWORD})).await;
    assert_eq!(resp.status(), 200);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(
        (
            done["progress"]["failed"].as_i64(),
            done["progress"]["imported"].as_i64()
        ),
        (Some(0), Some(2))
    );
    assert_eq!(nupkg(&srv, &repo, "Acme.Bad", "1.0.0").await.unwrap(), bad);
    let retried = items(&srv, &repo, id, Some("imported")).await;
    assert_eq!(
        retried.iter().find(|i| i["name"] == "Acme.Bad").unwrap()["attempts"],
        2
    );
}

/// A feed whose flat container serves another package's .nupkg for a
/// version it lists plants nothing, whatever the registration's SHA-512
/// says: not a version Forge lacks, and not over one it has, even with
/// `overwrite`.
#[tokio::test]
async fn a_feed_cannot_plant_another_package_under_a_listed_version() {
    let srv = forge().await;
    let source = Source::start().await;
    let repo = repo_name("nuget-planted");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    // Forge holds Acme.Victim 2.0.0.
    let ours = make_nupkg("Acme.Victim", "2.0.0");
    let token = srv.admin_token().await;
    let resp = srv
        .client()
        .put(format!("{}/repository/{repo}/package", srv.base_url))
        .header("X-NuGet-ApiKey", &token)
        .multipart(reqwest::multipart::Form::new().part(
            "package",
            reqwest::multipart::Part::bytes(ours.clone()).file_name("p.nupkg"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);

    // The feed lists Acme.Foo 1.0.0 and Acme.Bar 1.0.0, and its
    // registration lists the SHA-512 of the files it serves for them: other
    // bytes of Acme.Victim 2.0.0, and Acme.Fresh 3.0.0 (which Forge lacks).
    source.nuget(
        "nuget-hosted",
        "Acme.Foo",
        "1.0.0",
        make_nupkg_with_payload("Acme.Victim", "2.0.0", 64),
        "2021-01-01T00:00:00.000+00:00",
    );
    source.nuget(
        "nuget-hosted",
        "Acme.Bar",
        "1.0.0",
        make_nupkg("Acme.Fresh", "3.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );

    for on_conflict in ["skip", "overwrite"] {
        let mut body = from(source.feed_url("nuget-hosted"));
        body["on_conflict"] = json!(on_conflict);
        let id = start(&srv, &repo, body).await;
        let done = run(&srv, &repo, id).await;
        assert_eq!(done["state"], "completed", "{on_conflict}: {done}");
        let p = &done["progress"];
        assert_eq!(
            (
                p["failed"].as_i64(),
                p["imported"].as_i64(),
                p["replaced"].as_i64()
            ),
            (Some(2), Some(0), Some(0)),
            "{on_conflict}: {p}"
        );
        for (name, planted) in [
            ("Acme.Foo", "Acme.Victim 2.0.0"),
            ("Acme.Bar", "Acme.Fresh 3.0.0"),
        ] {
            let failed = item_of(&srv, &repo, id, name, "1.0.0").await;
            assert_eq!(failed["state"], "failed", "{on_conflict}: {failed}");
            assert!(
                failed["detail"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("the package is {planted}, not {name} 1.0.0")),
                "{on_conflict}: {failed}"
            );
        }
        // Nothing stored, neither under the listed ids nor the planted ones.
        assert!(nupkg(&srv, &repo, "Acme.Foo", "1.0.0").await.is_none());
        assert!(nupkg(&srv, &repo, "Acme.Bar", "1.0.0").await.is_none());
        assert!(nupkg(&srv, &repo, "Acme.Fresh", "3.0.0").await.is_none());
        assert_eq!(
            nupkg(&srv, &repo, "Acme.Victim", "2.0.0").await.unwrap(),
            ours,
            "{on_conflict}"
        );
    }
}

#[tokio::test]
async fn cancel_resume_delete_and_one_import_at_a_time() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.0.0",
        make_nupkg("Acme.Core", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    let repo = repo_name("nuget-cancel");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;

    let second = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports"),
        Some(from(source.feed_url("nuget-hosted"))),
    )
    .await;
    assert_eq!(second.status(), 409);
    let busy = admin(
        &srv,
        reqwest::Method::DELETE,
        &format!("/admin/repositories/{repo}/imports/{id}"),
        None,
    )
    .await;
    assert_eq!(busy.status(), 409);

    let cancelled = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports/{id}/cancel"),
        None,
    )
    .await;
    assert_eq!(cancelled.status(), 200);
    let view: Value = cancelled.json().await.unwrap();
    assert_eq!(view["state"], "cancelled");
    assert_eq!(view["has_password"], true);
    assert!(ImportWorker::new(srv.state.clone())
        .tick()
        .await
        .unwrap()
        .is_none());

    let resumed = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports/{id}/resume"),
        None,
    )
    .await;
    assert_eq!(resumed.status(), 200);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed");
    assert_eq!(done["progress"]["imported"], 1);

    let deleted = admin(
        &srv,
        reqwest::Method::DELETE,
        &format!("/admin/repositories/{repo}/imports/{id}"),
        None,
    )
    .await;
    assert_eq!(deleted.status(), 204);
    let gone = admin(
        &srv,
        reqwest::Method::GET,
        &format!("/admin/repositories/{repo}/imports/{id}"),
        None,
    )
    .await;
    assert_eq!(gone.status(), 404);
}

#[tokio::test]
async fn the_preflight_refuses_what_cannot_be_imported() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.0.0",
        make_nupkg("Acme.Core", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    source.nuget(
        "nuget-nosearch",
        "Acme.Core",
        "1.0.0",
        make_nupkg("Acme.Core", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    source.with(|s| s.no_search.insert("nuget-nosearch".into()));
    source.tag("docker-hosted", "app", "1.0", OCI_MANIFEST, b"{}");
    source.with(|s| s.no_catalog.insert("docker-hosted".into()));
    let repo = repo_name("nuget-preflight");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let proxy = repo_name("nuget-proxy");
    create_repo(&srv, json!({"name": proxy, "kind": "proxy", "remote_url": "https://api.nuget.org/v3/index.json"})).await;
    let images = repo_name("docker-preflight");
    create_repo(
        &srv,
        json!({"name": images, "kind": "hosted", "format": "docker"}),
    )
    .await;

    let attempt = |target: String, body: Value| {
        let srv = &srv;
        async move {
            let resp = admin(
                srv,
                reqwest::Method::POST,
                &format!("/admin/repositories/{target}/imports"),
                Some(body),
            )
            .await;
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };
    let mut wrong = from(source.feed_url("nuget-hosted"));
    wrong["password"] = json!("wrong");
    let (status, text) = attempt(repo.clone(), wrong).await;
    assert_eq!(status, 400);
    assert!(text.contains("refused the credentials"), "{text}");
    let (status, text) = attempt(repo.clone(), from(source.feed_url("nope"))).await;
    assert_eq!(status, 400);
    assert!(text.contains("404"), "{text}");
    let (status, _) = attempt(
        repo.clone(),
        json!({"url": "http://127.0.0.1:1/index.json"}),
    )
    .await;
    assert_eq!(status, 502);
    let (status, text) = attempt(repo.clone(), from(source.feed_url("nuget-nosearch"))).await;
    assert_eq!(status, 400);
    assert!(text.contains("offers no search"), "{text}");
    let mut invalid = from(source.feed_url("nuget-hosted"));
    invalid["names"] = json!(["Acme.Core", "../admin"]);
    let (status, text) = attempt(repo.clone(), invalid).await;
    assert_eq!(status, 400);
    assert!(text.contains("../admin"), "{text}");
    let (status, text) = attempt(images.clone(), from(source.registry_url("docker-hosted"))).await;
    assert_eq!(status, 400);
    assert!(text.contains("serves no catalog"), "{text}");
    let (status, _) = attempt(proxy, from(source.feed_url("nuget-hosted"))).await;
    assert_eq!(status, 400);
    let mut stray = from(source.url.clone());
    stray["repository"] = json!("nuget-hosted");
    stray["registry_url"] = json!("http://nexus:8082");
    let (status, _) = attempt(repo.clone(), stray).await;
    assert_eq!(status, 400, "registry_url is for Docker only");
    let mut orphan = from(source.registry_url("docker-hosted"));
    orphan["registry_url"] = json!("http://nexus:8082");
    let (status, _) = attempt(images, orphan).await;
    assert_eq!(status, 400, "registry_url goes with repository");
    let (status, _) = attempt(
        repo,
        json!({"url": source.feed_url("nuget-hosted"), "username": USER}),
    )
    .await;
    assert_eq!(status, 400, "a username without a password");
}

/// A registry that answers `/v2/` and its catalog to a bearer token only,
/// which its token service (`/token`) gives to the Basic credentials.
/// Returns its URL.
async fn token_registry() -> String {
    const TOKEN: &str = "a-registry-token";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let realm = format!("{url}/token");
    let app = axum::Router::new().fallback(move |req: Request| {
        let realm = realm.clone();
        async move {
            let authorization = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if req.uri().path() == "/token" {
                let expected = format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASSWORD}"))
                );
                return if authorization == expected {
                    json_response(json!({"token": TOKEN, "expires_in": 300}))
                } else {
                    StatusCode::UNAUTHORIZED.into_response()
                };
            }
            if authorization != format!("Bearer {TOKEN}") {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(
                        header::WWW_AUTHENTICATE,
                        format!("Bearer realm=\"{realm}\",service=\"registry\""),
                    )],
                )
                    .into_response();
            }
            match req.uri().path() {
                "/v2/" => json_response(json!({})),
                "/v2/_catalog" => json_response(json!({"repositories": ["app"]})),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    url
}

/// #775: the registry's bearer token is cached, and a preflight must not
/// pass on the token an earlier preflight got with other credentials.
#[tokio::test]
async fn a_registry_preflight_checks_its_own_credentials_after_one_that_passed() {
    let srv = forge().await;
    let registry = token_registry().await;
    let attempt = |body: Value| {
        let srv = &srv;
        async move {
            let repo = repo_name("docker-token-preflight");
            create_repo(
                srv,
                json!({"name": repo, "kind": "hosted", "format": "docker"}),
            )
            .await;
            let resp = admin(
                srv,
                reqwest::Method::POST,
                &format!("/admin/repositories/{repo}/imports"),
                Some(body),
            )
            .await;
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };

    let (status, text) = attempt(from(registry.clone())).await;
    assert_eq!(status, 201, "{text}");
    let mut wrong = from(registry.clone());
    wrong["password"] = json!("wrong");
    let (status, text) = attempt(wrong).await;
    assert_ne!(status, 201, "a wrong password passed the preflight: {text}");
    assert!(text.contains("the registry API does not answer"), "{text}");
    let (status, text) = attempt(json!({"url": registry})).await;
    assert_ne!(status, 201, "no credentials passed the preflight: {text}");
    assert!(text.contains("the registry API does not answer"), "{text}");
    // The right credentials still pass.
    let (status, text) = attempt(from(registry)).await;
    assert_eq!(status, 201, "{text}");
}

#[tokio::test]
async fn named_packages_and_images_come_from_a_source_without_search_or_catalog() {
    let srv = forge().await;
    let source = Source::start().await;
    for version in ["1.0.0", "1.1.0"] {
        source.nuget(
            "nuget-hosted",
            "Acme.Core",
            version,
            make_nupkg("Acme.Core", version),
            "2021-01-01T00:00:00.000+00:00",
        );
    }
    source.nuget(
        "nuget-hosted",
        "Acme.Other",
        "1.0.0",
        make_nupkg("Acme.Other", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    let cfg = config("amd64");
    let layer = b"the layer".to_vec();
    source.blob("docker-hosted", "team/app", &cfg);
    source.blob("docker-hosted", "team/app", &layer);
    source.tag(
        "docker-hosted",
        "team/app",
        "1.0",
        OCI_MANIFEST,
        &image(&cfg, &layer),
    );
    source.with(|s| {
        s.no_search.insert("nuget-hosted".into());
        s.no_catalog.insert("docker-hosted".into());
    });

    let repo = repo_name("nuget-named");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let mut body = from(source.feed_url("nuget-hosted"));
    body["names"] = json!(["Acme.Core", "Acme.Missing", "acme.core"]);
    let id = start(&srv, &repo, body).await;
    let queued = get_import(&srv, &repo, id).await;
    assert_eq!(queued["names"], json!(["Acme.Core", "Acme.Missing"]));
    assert_eq!(queued["source_total"], Value::Null);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 2, "{done}");
    let failed = items(&srv, &repo, id, Some("failed")).await;
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["name"], "Acme.Missing");
    assert!(
        failed[0]["detail"].as_str().unwrap().contains("no package"),
        "{failed:?}"
    );
    assert!(nupkg(&srv, &repo, "Acme.Other", "1.0.0").await.is_none());

    let images = repo_name("docker-named");
    create_repo(
        &srv,
        json!({"name": images, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let mut body = from(source.registry_url("docker-hosted"));
    body["names"] = json!(["team/app", "team/gone"]);
    let id = start(&srv, &images, body).await;
    let done = run(&srv, &images, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 1, "{done}");
    assert_eq!(done["progress"]["failed"], 1, "{done}");
}

/// The items of the import `id` by `name@version` (`name` alone without a
/// version), and their state.
async fn item_states(srv: &TestServer, repo: &str, id: i64) -> BTreeMap<String, String> {
    items(srv, repo, id, None)
        .await
        .iter()
        .map(|item| {
            let name = item["name"].as_str().unwrap();
            let version = item["version"].as_str().unwrap_or_default();
            let key = if version.is_empty() {
                name.to_string()
            } else {
                format!("{name}@{version}")
            };
            (key, item["state"].as_str().unwrap().to_string())
        })
        .collect()
}

/// The detail of the failed item `name`.
async fn failure_of(srv: &TestServer, repo: &str, id: i64, name: &str) -> String {
    let failed = items(srv, repo, id, Some("failed")).await;
    let item = failed
        .iter()
        .find(|item| item["name"] == name)
        .unwrap_or_else(|| panic!("{name} is no failed item: {failed:?}"));
    item["detail"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn a_package_the_feed_refuses_is_a_failed_item_and_the_search_goes_on() {
    let srv = forge().await;
    let source = Source::start().await;
    let feed = "nuget-refusing";
    for id in ["Acme.A", "Acme.B", "Acme.C"] {
        source.nuget(
            feed,
            id,
            "1.0.0",
            make_nupkg(id, "1.0.0"),
            "2021-01-01T00:00:00.000+00:00",
        );
    }
    // The search lists Acme.B, but its versions are forbidden to the
    // import's user.
    source.with(|s| {
        s.refused.insert(
            format!("/repository/{feed}/flat/acme.b/index.json"),
            StatusCode::FORBIDDEN,
        );
    });

    let repo = repo_name("nuget-refused");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url(feed))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 2, "{done}");
    assert_eq!(done["progress"]["failed"], 1, "{done}");
    let states = item_states(&srv, &repo, id).await;
    assert_eq!(states["Acme.A@1.0.0"], "imported", "{states:?}");
    assert_eq!(states["Acme.B"], "failed", "{states:?}");
    assert_eq!(states["Acme.C@1.0.0"], "imported", "{states:?}");
    let detail = failure_of(&srv, &repo, id, "Acme.B").await;
    assert!(detail.contains("403"), "{detail}");
    assert!(nupkg(&srv, &repo, "Acme.A", "1.0.0").await.is_some());
    assert!(nupkg(&srv, &repo, "Acme.C", "1.0.0").await.is_some());
}

#[tokio::test]
async fn a_package_the_npm_registry_fails_on_is_a_failed_item_and_the_names_go_on() {
    let srv = forge().await;
    let source = Source::start().await;
    let reg = "npm-failing";
    for name in ["alpha", "beta", "gamma"] {
        source.npm_version(
            reg,
            name,
            "1.0.0",
            tgz(name, "1.0.0", name),
            "2022-02-02T00:00:00.000Z",
        );
        source.npm_tag(reg, name, "latest", "1.0.0");
    }
    // The registry fails on beta's packument, every time.
    source.with(|s| {
        s.refused.insert(
            format!("/repository/{reg}/beta"),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    });

    let repo = repo_name("npm-failing");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let mut body = from(source.npm_url(reg));
    body["names"] = json!(["alpha", "beta", "gamma"]);
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["failed"], 1, "{done}");
    let states = item_states(&srv, &repo, id).await;
    assert_eq!(states["alpha@1.0.0"], "imported", "{states:?}");
    assert_eq!(states["beta"], "failed", "{states:?}");
    assert_eq!(states["gamma@1.0.0"], "imported", "{states:?}");
    assert!(!states.keys().any(|k| k.starts_with("beta@")), "{states:?}");
    let detail = failure_of(&srv, &repo, id, "beta").await;
    assert!(detail.contains("500"), "{detail}");
    assert!(npm_tarball(&srv, &repo, "gamma", "1.0.0").await.is_some());
}

#[tokio::test]
async fn an_image_whose_tags_are_refused_is_a_failed_item_and_the_catalog_goes_on() {
    let srv = forge().await;
    let source = Source::start().await;
    let reg = "docker-rules";
    // More images than a catalog page holds; team-b/app is listed, but its
    // tags are not the import's user's to read.
    for name in ["team-a/app", "team-b/app", "tools/cli"] {
        let cfg = config("amd64");
        let layer = format!("layer of {name}").into_bytes();
        source.blob(reg, name, &cfg);
        source.blob(reg, name, &layer);
        source.tag(reg, name, "1.0", OCI_MANIFEST, &image(&cfg, &layer));
    }
    source.with(|s| {
        s.refused.insert(
            format!("/repository/{reg}/v2/team-b/app/tags/list"),
            StatusCode::UNAUTHORIZED,
        );
    });

    let repo = repo_name("docker-refused");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let id = start(&srv, &repo, from(source.registry_url(reg))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 2, "{done}");
    assert_eq!(done["progress"]["failed"], 1, "{done}");
    let states = item_states(&srv, &repo, id).await;
    assert_eq!(states["team-a/app@1.0"], "imported", "{states:?}");
    assert_eq!(states["team-b/app"], "failed", "{states:?}");
    assert_eq!(states["tools/cli@1.0"], "imported", "{states:?}");
    let detail = failure_of(&srv, &repo, id, "team-b/app").await;
    assert!(detail.contains("refused"), "{detail}");
}

// ── Docker ──────────────────────────────────────────────────────────────────

fn config(arch: &str) -> Vec<u8> {
    json!({"architecture": arch, "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}})
        .to_string()
        .into_bytes()
}

fn image(config: &[u8], layer: &[u8]) -> Vec<u8> {
    json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": OCI_CONFIG, "digest": digest(config), "size": config.len()},
        "layers": [{"mediaType": LAYER, "digest": digest(layer), "size": layer.len()}],
    })
    .to_string()
    .into_bytes()
}

/// An artifact (an SBOM) referring to `subject`, its blobs pushed.
fn sbom(source: &Source, registry: &str, name: &str, subject: &Value) -> Vec<u8> {
    let empty = b"{}".to_vec();
    source.blob(registry, name, &empty);
    json!({
        "schemaVersion": 2, "mediaType": OCI_MANIFEST, "artifactType": "application/spdx+json",
        "config": {"mediaType": OCI_EMPTY, "digest": digest(&empty), "size": 2},
        "layers": [{"mediaType": OCI_EMPTY, "digest": digest(&empty), "size": 2}],
        "subject": subject,
    })
    .to_string()
    .into_bytes()
}

/// A two-platform index of `name`, its children pushed by digest; returns
/// the index and its children's descriptors.
fn two_platforms(source: &Source, registry: &str, name: &str) -> (Vec<u8>, Vec<Value>) {
    let mut children = Vec::new();
    for arch in ["amd64", "arm64"] {
        let cfg = config(arch);
        let layer = format!("layer of {name} for {arch}").into_bytes();
        source.blob(registry, name, &cfg);
        source.blob(registry, name, &layer);
        let manifest = image(&cfg, &layer);
        source.manifest(registry, name, OCI_MANIFEST, &manifest);
        children.push(json!({"mediaType": OCI_MANIFEST, "digest": digest(&manifest), "size": manifest.len(), "platform": {"architecture": arch, "os": "linux"}}));
    }
    let index = json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": children})
        .to_string()
        .into_bytes();
    (index, children)
}

async fn repository_id(srv: &TestServer, repo: &str) -> i64 {
    forge_db::repository_dao::find_repository_by_name(&srv.pool, repo)
        .await
        .unwrap()
        .unwrap()
        .id
}

#[tokio::test]
async fn docker_import_walks_the_catalog_and_copies_indexes_signatures_and_referrers() {
    let srv = forge().await;
    let source = Source::start().await;
    let name = "team/app";

    let (index, children) = two_platforms(&source, "docker-hosted", name);
    source.tag("docker-hosted", name, "1.0", OCI_INDEX, &index);

    // A cosign signature under its tag (it refers to the index by its tag's
    // name only), and an SBOM pushed by digest, listed by the referrers API.
    let payload = b"signature payload".to_vec();
    source.blob("docker-hosted", name, &payload);
    let empty = b"{}".to_vec();
    source.blob("docker-hosted", name, &empty);
    let signature = json!({
        "schemaVersion": 2, "mediaType": OCI_MANIFEST,
        "config": {"mediaType": OCI_EMPTY, "digest": digest(&empty), "size": 2},
        "layers": [{"mediaType": "application/vnd.dev.cosign.simplesigning.v1+json", "digest": digest(&payload), "size": payload.len()}],
    })
    .to_string()
    .into_bytes();
    let sig_tag = format!("sha256-{}.sig", sha256(&index));
    source.tag("docker-hosted", name, &sig_tag, OCI_MANIFEST, &signature);
    let subject = json!({"mediaType": OCI_INDEX, "digest": digest(&index), "size": index.len()});
    let sbom = sbom(&source, "docker-hosted", name, &subject);
    source.manifest("docker-hosted", name, OCI_MANIFEST, &sbom);
    // An untagged image that refers to nothing: not copied.
    let stray_cfg = config("s390x");
    source.blob("docker-hosted", name, &stray_cfg);
    let stray = image(&stray_cfg, &empty);
    source.manifest("docker-hosted", name, OCI_MANIFEST, &stray);
    // More images than a catalog page holds.
    for other in ["team/base", "tools/cli"] {
        let cfg = config("amd64");
        let layer = format!("layer of {other}").into_bytes();
        source.blob("docker-hosted", other, &cfg);
        source.blob("docker-hosted", other, &layer);
        source.tag(
            "docker-hosted",
            other,
            "latest",
            OCI_MANIFEST,
            &image(&cfg, &layer),
        );
    }

    let repo = repo_name("docker-import");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let started = Utc::now();
    let id = start(&srv, &repo, from(source.registry_url("docker-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["source_server"], SERVER);
    // Four tags and the SBOM; the children came with the index and the
    // stray manifest is listed nowhere.
    assert_eq!(done["progress"]["imported"], 5, "{done}");
    assert_eq!(done["progress"]["failed"], 0);

    let repo_id = repository_id(&srv, &repo).await;
    let tagged = forge_db::oci_dao::find_tag(&srv.pool, repo_id, name, "1.0")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tagged.manifest.digest, digest(&index));
    // The registry API says nothing of when a tag was pushed: it is created
    // at its import.
    assert!(tagged.updated_at >= started, "{}", tagged.updated_at);
    assert!(
        tagged.manifest.created_at >= started,
        "{}",
        tagged.manifest.created_at
    );
    for child in &children {
        let d = child["digest"].as_str().unwrap();
        assert!(
            forge_db::oci_dao::find_manifest(&srv.pool, repo_id, name, d)
                .await
                .unwrap()
                .is_some()
        );
    }
    for other in ["team/base", "tools/cli"] {
        assert!(
            forge_db::oci_dao::find_tag(&srv.pool, repo_id, other, "latest")
                .await
                .unwrap()
                .is_some(),
            "{other}"
        );
    }
    let sig = forge_db::oci_dao::find_tag(&srv.pool, repo_id, name, &sig_tag)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sig.manifest.digest, digest(&signature));
    let referrers = forge_db::oci_dao::list_referrers(&srv.pool, repo_id, name, &digest(&index))
        .await
        .unwrap();
    let referrer_digests: Vec<String> = referrers.iter().map(|r| r.digest.clone()).collect();
    assert_eq!(referrer_digests, vec![digest(&sbom)]);
    assert!(
        forge_db::oci_dao::find_manifest(&srv.pool, repo_id, name, &digest(&stray))
            .await
            .unwrap()
            .is_none()
    );

    // Pulled through the registry, the index is byte for byte the source's.
    let token = srv.admin_token().await;
    let (user, _) = srv.admin_basic();
    let bearer: Value = srv
        .client()
        .get(format!("{}/v2/token", srv.base_url))
        .query(&[
            ("service", "test.local"),
            ("scope", &format!("repository:{repo}/{name}:pull")),
        ])
        .basic_auth(user, Some(token))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pulled = srv
        .client()
        .get(format!("{}/v2/{repo}/{name}/manifests/1.0", srv.base_url))
        .bearer_auth(bearer["token"].as_str().unwrap())
        .header("accept", OCI_INDEX)
        .send()
        .await
        .unwrap();
    assert_eq!(pulled.status(), 200);
    assert_eq!(pulled.bytes().await.unwrap().to_vec(), index);

    // A second run finds everything in place.
    let again = start(&srv, &repo, from(source.registry_url("docker-hosted"))).await;
    let done = run(&srv, &repo, again).await;
    assert_eq!(done["state"], "completed");
    assert_eq!(done["progress"]["imported"], 0, "{done}");
    assert_eq!(done["progress"]["identical"], 5, "{done}");
}

/// Push the image of `cfg` and `layer` to `repo` as `docker push` does,
/// under `tag`; returns its digest.
async fn push(
    srv: &TestServer,
    repo: &str,
    name: &str,
    tag: &str,
    cfg: &[u8],
    layer: &[u8],
) -> String {
    let (user, _) = srv.admin_basic();
    let bearer: Value = srv
        .client()
        .get(format!("{}/v2/token", srv.base_url))
        .query(&[
            ("service", "test.local"),
            ("scope", &format!("repository:{repo}/{name}:pull,push")),
        ])
        .basic_auth(user, Some(srv.admin_token().await))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bearer = bearer["token"].as_str().unwrap();
    let base = format!("{}/v2/{repo}/{name}", srv.base_url);
    for blob in [cfg, layer] {
        let resp = srv
            .client()
            .post(format!("{base}/blobs/uploads/"))
            .query(&[("digest", digest(blob))])
            .bearer_auth(bearer)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(blob.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    }
    let manifest = image(cfg, layer);
    let resp = srv
        .client()
        .put(format!("{base}/manifests/{tag}"))
        .bearer_auth(bearer)
        .header(header::CONTENT_TYPE, OCI_MANIFEST)
        .body(manifest.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    digest(&manifest)
}

/// What an import did with `team/app:1.4`, whose layer it was copying when
/// the tag was pushed to Forge.
struct Raced {
    srv: TestServer,
    repo: String,
    /// The import's only item.
    item: Value,
    import: Value,
    /// The digests of the source's image, of the one Forge had when the
    /// import started, and of the one pushed during the copy.
    source: String,
    before: Option<String>,
    pushed: String,
}

impl Raced {
    /// The digest the tag points at in the end.
    async fn tagged(&self) -> String {
        let repo_id = repository_id(&self.srv, &self.repo).await;
        forge_db::oci_dao::find_tag(&self.srv.pool, repo_id, "team/app", "1.4")
            .await
            .unwrap()
            .unwrap()
            .manifest
            .digest
    }
}

/// Import `team/app:1.4` with `on_conflict` into a repository made with
/// `settings`, which has another image under the tag if `tagged_before`,
/// and push the tag once the import has decided and copies the layer:
/// the source's own image if `same`, else a third one.
async fn push_during_the_copy(
    on_conflict: &str,
    settings: Value,
    tagged_before: bool,
    same: bool,
) -> Raced {
    let srv = forge().await;
    let source = Source::start().await;
    let (registry, name, tag) = ("docker-hosted", "team/app", "1.4");
    let (cfg, layer) = (config("amd64"), b"the source's layer".to_vec());
    source.blob(registry, name, &cfg);
    source.blob(registry, name, &layer);
    let manifest = image(&cfg, &layer);
    source.tag(registry, name, tag, OCI_MANIFEST, &manifest);

    let repo = repo_name("docker-race");
    let mut body = json!({"name": repo, "kind": "hosted", "format": "docker"});
    body.as_object_mut()
        .unwrap()
        .extend(settings.as_object().unwrap().clone());
    create_repo(&srv, body).await;
    let before = if tagged_before {
        Some(push(&srv, &repo, name, tag, &cfg, b"the layer before").await)
    } else {
        None
    };

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let path = format!("/repository/{registry}/v2/{name}/blobs/{}", digest(&layer));
    source.with(|s| s.held.insert(path, barrier.clone()));
    let mut request = from(source.registry_url(registry));
    request["on_conflict"] = json!(on_conflict);
    let id = start(&srv, &repo, request).await;
    let pushed_layer: &[u8] = if same { &layer } else { b"the pushed layer" };
    let (import, pushed) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(run(&srv, &repo, id), async {
            barrier.wait().await;
            let pushed = push(&srv, &repo, name, tag, &cfg, pushed_layer).await;
            barrier.wait().await;
            pushed
        })
    })
    .await
    .expect("the import copies the layer and ends");
    let mut items = items(&srv, &repo, id, None).await;
    assert_eq!(items.len(), 1, "{items:?}");
    Raced {
        repo,
        item: items.remove(0),
        import,
        source: digest(&manifest),
        before,
        pushed,
        srv,
    }
}

#[tokio::test]
async fn a_tag_pushed_while_an_import_copies_it_is_a_conflict_and_stays() {
    for (on_conflict, immutable) in [("skip", false), ("skip", true), ("fail", false)] {
        let case = format!("{on_conflict}, immutable: {immutable}");
        let settings = if immutable {
            json!({"immutable_tags": true})
        } else {
            json!({})
        };
        let raced = push_during_the_copy(on_conflict, settings, false, false).await;
        assert_eq!(raced.tagged().await, raced.pushed, "{case}");
        assert_eq!(raced.item["state"], "conflict", "{case}: {}", raced.item);
        let detail = raced.item["detail"].as_str().unwrap();
        assert!(detail.contains(&raced.pushed), "{case}: {detail}");
        assert_eq!(detail.contains("immutable"), immutable, "{case}: {detail}");
        let ended = if on_conflict == "fail" {
            "failed"
        } else {
            "completed"
        };
        assert_eq!(raced.import["state"], ended, "{case}: {}", raced.import);

        // The source's manifest is not stored, and the layer copied for it
        // is one the sweeper removes: the pushed image keeps its own.
        let pool = &raced.srv.pool;
        let repo_id = repository_id(&raced.srv, &raced.repo).await;
        let find = |d: String| async move {
            forge_db::oci_dao::find_manifest(pool, repo_id, "team/app", &d)
                .await
                .unwrap()
        };
        assert!(find(raced.source.clone()).await.is_none(), "{case}");
        let links = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT digest FROM oci_blob_link WHERE repository_id = $1 ORDER BY digest",
            )
            .bind(repo_id)
            .fetch_all(pool)
            .await
            .unwrap()
        };
        assert!(links().await.contains(&digest(b"the source's layer")));
        sqlx::query("UPDATE oci_blob_link SET last_used_at = now() - interval '2 days'")
            .execute(pool)
            .await
            .unwrap();
        let day = chrono::Duration::days(1);
        forge_server::images::gc::sweep_once(pool, day, day, day)
            .await
            .unwrap();
        let mut kept = vec![digest(&config("amd64")), digest(b"the pushed layer")];
        kept.sort();
        assert_eq!(links().await, kept, "{case}");
    }
}

#[tokio::test]
async fn the_same_image_pushed_while_an_import_copies_it_is_identical() {
    for on_conflict in ["skip", "overwrite"] {
        let raced = push_during_the_copy(on_conflict, json!({}), false, true).await;
        assert_eq!(raced.pushed, raced.source);
        assert_eq!(raced.tagged().await, raced.source, "{on_conflict}");
        assert_eq!(raced.item["state"], "identical", "{}", raced.item);
    }
}

#[tokio::test]
async fn an_overwriting_import_moves_a_tag_pushed_meanwhile_and_names_what_it_replaced() {
    for tagged_before in [false, true] {
        let raced = push_during_the_copy("overwrite", json!({}), tagged_before, false).await;
        assert_eq!(raced.tagged().await, raced.source);
        assert_eq!(raced.item["state"], "replaced", "{}", raced.item);
        let detail = raced.item["detail"].as_str().unwrap();
        assert!(detail.contains(&raced.pushed), "{detail}");
        assert_ne!(raced.before.as_ref(), Some(&raced.pushed));
    }
}

#[tokio::test]
async fn an_overwriting_import_moves_an_immutable_tag_only_when_mutable_tags_names_it() {
    let settings = |pattern: &str| json!({"immutable_tags": true, "mutable_tags": [pattern]});
    let raced = push_during_the_copy("overwrite", settings("team/*:1.*"), true, false).await;
    assert_eq!(raced.tagged().await, raced.source);
    assert_eq!(raced.item["state"], "replaced", "{}", raced.item);

    let raced = push_during_the_copy("overwrite", settings("other/*:1.*"), false, false).await;
    assert_eq!(raced.tagged().await, raced.pushed);
    assert_eq!(raced.item["state"], "conflict", "{}", raced.item);
    let detail = raced.item["detail"].as_str().unwrap();
    assert!(detail.contains("immutable"), "{detail}");
}

#[tokio::test]
async fn without_the_referrers_api_a_referrer_comes_through_the_tag_schema() {
    let srv = forge().await;
    let source = Source::start().await;
    let name = "team/app";
    let (index, _) = two_platforms(&source, "docker-hosted", name);
    source.tag("docker-hosted", name, "1.0", OCI_INDEX, &index);
    // What an OCI 1.1 client (`oras attach`) pushes to a registry without
    // the referrers API: the referrer by digest, and an index of the
    // subject's referrers under the tag `sha256-<subject>`.
    let subject = json!({"mediaType": OCI_INDEX, "digest": digest(&index), "size": index.len()});
    let sbom = sbom(&source, "docker-hosted", name, &subject);
    source.manifest("docker-hosted", name, OCI_MANIFEST, &sbom);
    let referrers = json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [
        {"mediaType": OCI_MANIFEST, "digest": digest(&sbom), "size": sbom.len(), "artifactType": "application/spdx+json"}
    ]})
    .to_string()
    .into_bytes();
    source.tag(
        "docker-hosted",
        name,
        &format!("sha256-{}", sha256(&index)),
        OCI_INDEX,
        &referrers,
    );
    source.with(|s| s.no_referrers.insert("docker-hosted".into()));

    let repo = repo_name("docker-tag-schema");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let id = start(&srv, &repo, from(source.registry_url("docker-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 2, "{done}");
    let repo_id = repository_id(&srv, &repo).await;
    let found = forge_db::oci_dao::list_referrers(&srv.pool, repo_id, name, &digest(&index))
        .await
        .unwrap();
    assert_eq!(
        found.iter().map(|r| r.digest.clone()).collect::<Vec<_>>(),
        vec![digest(&sbom)]
    );
}

// ── Upgrades ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_import_stored_before_the_upgrade_lists_and_resumes() {
    let srv = forge().await;
    let source = Source::start().await;
    for id in ["Acme.Core", "Acme.Web"] {
        source.nuget(
            "nuget-hosted",
            id,
            "1.0.0",
            make_nupkg(id, "1.0.0"),
            "2021-01-01T00:00:00.000+00:00",
        );
    }
    let repo = repo_name("nuget-legacy");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let repo_id = repository_id(&srv, &repo).await;
    let (admin_name, _) = srv.admin_basic();
    let admin_id = sqlx::query_scalar!("SELECT id FROM app_user WHERE username = $1", admin_name)
        .fetch_one(&srv.pool)
        .await
        .unwrap();

    // What the upgrade leaves of an import of a Nexus server and repository
    // that failed while it scanned: its scan starts again, and an item it had
    // found (in the shape the Nexus REST API listed it) is still pending.
    let id = sqlx::query_scalar!(
        r#"
        INSERT INTO repository_import
            (repository_id, url, source_repository, username, on_conflict, concurrency,
             dry_run, state, phase, scan_listing, source_server, created_by, last_error)
        VALUES ($1, $2, 'nuget-hosted', $3, 'skip', 2, false, 'failed', 'scan', 'search',
                'Nexus/3.70.1-02 (OSS)', $4, 'Nexus is unreachable')
        RETURNING id
        "#,
        repo_id,
        source.url,
        USER,
        admin_id
    )
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    sqlx::query!(
        r#"
        INSERT INTO repository_import_item (import_id, kind, name, version, state, source)
        VALUES ($1, 'component', 'Acme.Core', '1.0.0', 'pending', $2)
        "#,
        id,
        json!({"name": "Acme.Core", "version": "1.0.0", "assets": [
            {"path": "Acme.Core/1.0.0", "checksum": {"sha1": "00"}}
        ]})
    )
    .execute(&srv.pool)
    .await
    .unwrap();
    {
        let mut tx = srv.pool.begin().await.unwrap();
        forge_db::secret_dao::set_import_password(
            &mut tx,
            &srv.state.envelope,
            id,
            &forge_crypto::PlaintextSecret::from(PASSWORD.to_string()),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let listed: Vec<Value> = admin(
        &srv,
        reqwest::Method::GET,
        &format!("/admin/repositories/{repo}/imports"),
        None,
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["url"], source.feed_url("nuget-hosted"));
    assert_eq!(listed[0]["source_server"], "Nexus/3.70.1-02 (OSS)");
    assert_eq!(listed[0]["progress"]["pending"], 1);

    let resumed = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports/{id}/resume"),
        None,
    )
    .await;
    assert_eq!(resumed.status(), 200, "{}", resumed.text().await.unwrap());
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["found"], 2);
    assert_eq!(done["progress"]["imported"], 2, "{done}");
    assert!(nupkg(&srv, &repo, "Acme.Core", "1.0.0").await.is_some());
    assert!(nupkg(&srv, &repo, "Acme.Web", "1.0.0").await.is_some());
}

// ── Secret encryption ───────────────────────────────────────────────────────

#[tokio::test]
async fn the_password_is_sealed_at_rest() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.0.0",
        make_nupkg("Acme.Core", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    let repo = repo_name("nuget-sealed");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let sealed = sqlx::query_scalar!(
        "SELECT password_enc FROM repository_import WHERE id = $1",
        id
    )
    .fetch_one(&srv.pool)
    .await
    .unwrap()
    .expect("sealed password");
    assert!(!sealed
        .windows(PASSWORD.len())
        .any(|w| w == PASSWORD.as_bytes()));

    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 1);
}

#[tokio::test]
async fn a_url_with_credentials_in_it_is_refused_and_nothing_is_stored() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.0.0",
        make_nupkg("Acme.Core", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    let repo = repo_name("nuget-userinfo");
    create_repo(&srv, json!({"name": repo, "kind": "hosted"})).await;
    let images = repo_name("docker-userinfo");
    create_repo(
        &srv,
        json!({"name": images, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let with_userinfo = |url: &str| url.replacen("://", &format!("://{USER}:{PASSWORD}@"), 1);

    let attempt = |target: String, body: Value| {
        let srv = &srv;
        async move {
            let resp = admin(
                srv,
                reqwest::Method::POST,
                &format!("/admin/repositories/{target}/imports"),
                Some(body),
            )
            .await;
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };
    let listed = |target: String| {
        let srv = &srv;
        async move {
            let resp = admin(
                srv,
                reqwest::Method::GET,
                &format!("/admin/repositories/{target}/imports"),
                None,
            )
            .await;
            assert_eq!(resp.status(), 200);
            resp.json::<Vec<Value>>().await.unwrap()
        }
    };

    // The source's URL, as sources.list would write it.
    let (status, text) = attempt(
        repo.clone(),
        json!({"url": with_userinfo(&source.feed_url("nuget-hosted"))}),
    )
    .await;
    assert_eq!(status, 400, "{text}");
    assert!(
        text.contains("url must not embed credentials; use username / password"),
        "{text}"
    );
    assert!(!text.contains(PASSWORD), "{text}");
    // A username alone is credentials too, also beside username / password.
    let mut user_only = from(
        source
            .feed_url("nuget-hosted")
            .replacen("://", "://someone@", 1),
    );
    user_only["dry_run"] = json!(true);
    let (status, text) = attempt(repo.clone(), user_only).await;
    assert_eq!(status, 400, "{text}");
    assert!(text.contains("must not embed credentials"), "{text}");

    // A Nexus Docker repository's connector.
    let mut nexus = from(source.url.clone());
    nexus["repository"] = json!("docker-hosted");
    nexus["registry_url"] = json!(with_userinfo(&source.url));
    let (status, text) = attempt(images.clone(), nexus).await;
    assert_eq!(status, 400, "{text}");
    assert!(
        text.contains("registry_url must not embed credentials; use username / password"),
        "{text}"
    );

    assert!(listed(repo.clone()).await.is_empty());
    assert!(listed(images.clone()).await.is_empty());
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM repository_import")
        .fetch_one(&srv.pool)
        .await
        .unwrap();
    assert_eq!(stored, 0, "the refused requests stored no import");

    // The same source, with the credentials in username / password.
    let id = start(&srv, &repo, from(source.feed_url("nuget-hosted"))).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
}

// ── npm ─────────────────────────────────────────────────────────────────────

/// A path of an npm repository of Forge, read as the administrator.
async fn npm_get(srv: &TestServer, repo: &str, path: &str) -> reqwest::Response {
    let (u, p) = srv.admin_basic();
    srv.client()
        .get(format!("{}/repository/{repo}/{path}", srv.base_url))
        .basic_auth(u, Some(p))
        .send()
        .await
        .unwrap()
}

/// Forge's full packument of `name`.
async fn packument(srv: &TestServer, repo: &str, name: &str) -> Value {
    let resp = npm_get(srv, repo, &name.replacen('/', "%2f", 1)).await;
    assert_eq!(resp.status(), 200, "{name}");
    resp.json().await.unwrap()
}

/// The tarball of `name@version` Forge serves, if it has it.
async fn npm_tarball(srv: &TestServer, repo: &str, name: &str, version: &str) -> Option<Vec<u8>> {
    let unscoped = name.rsplit('/').next().unwrap();
    let resp = npm_get(srv, repo, &format!("{name}/-/{unscoped}-{version}.tgz")).await;
    (resp.status() == 200).then_some(resp.bytes().await.unwrap().to_vec())
}

/// The item of an import of `kind` `name` `version`.
async fn item_of(srv: &TestServer, repo: &str, id: i64, name: &str, version: &str) -> Value {
    items(srv, repo, id, None)
        .await
        .into_iter()
        .find(|i| i["name"] == name && i["version"] == version)
        .unwrap_or_else(|| panic!("no item {name} {version}"))
}

fn parse_time(t: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(t).unwrap().with_timezone(&Utc)
}

#[tokio::test]
async fn npm_import_keeps_bytes_times_tags_and_deprecations_and_a_second_run_copies_only_what_is_new(
) {
    let srv = forge().await;
    let source = Source::start().await;
    let reg = "npm-hosted";
    let alpha = tgz("alpha", "1.0.0", "one");
    source.npm_version(
        reg,
        "alpha",
        "1.0.0",
        alpha.clone(),
        "2020-01-02T03:04:05.678Z",
    );
    source.npm_version(
        reg,
        "alpha",
        "1.1.0",
        tgz("alpha", "1.1.0", "two"),
        "2021-01-01T00:00:00.000Z",
    );
    source.npm_version(
        reg,
        "alpha",
        "2.0.0-beta.1",
        tgz("alpha", "2.0.0-beta.1", "three"),
        "2022-01-01T00:00:00.000Z",
    );
    source.npm_tag(reg, "alpha", "latest", "1.1.0");
    source.npm_tag(reg, "alpha", "next", "2.0.0-beta.1");
    source.npm(reg, |r| {
        r.packages
            .get_mut("alpha")
            .unwrap()
            .get_mut("1.0.0")
            .unwrap()
            .deprecated = Some("use 1.1.0".into())
    });
    let ui = tgz("@acme/ui", "1.0.0", "ui");
    source.npm_version(
        reg,
        "@acme/ui",
        "1.0.0",
        ui.clone(),
        "2023-05-06T07:08:09.000Z",
    );
    source.npm_tag(reg, "@acme/ui", "latest", "1.0.0");
    // An old package, with `dist.shasum` alone.
    source.npm_version(
        reg,
        "legacy",
        "0.1.0",
        tgz("legacy", "0.1.0", "old"),
        "2015-01-01T00:00:00.000Z",
    );
    source.npm(reg, |r| {
        r.packages
            .get_mut("legacy")
            .unwrap()
            .get_mut("0.1.0")
            .unwrap()
            .integrity = false
    });
    source.npm_tag(reg, "legacy", "latest", "0.1.0");

    let repo = repo_name("npm-import");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let id = start(&srv, &repo, from(source.npm_url(reg))).await;
    let queued = get_import(&srv, &repo, id).await;
    assert_eq!(queued["url"], source.npm_url(reg));
    // Another Forge's search lists every package; it pages by two here.
    assert_eq!(queued["listing"], "search");
    assert_eq!(queued["source_total"], 3);
    assert_eq!(queued["source_server"], SERVER);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    // Five versions and four dist-tags.
    assert_eq!(done["progress"]["found"], 9, "{done}");
    assert_eq!(done["progress"]["imported"], 9, "{done}");
    assert_eq!(done["has_password"], false);

    // The tarballs came from the import's URL (the packuments name another
    // host), with their bytes; the publish times are the registry's.
    assert_eq!(
        npm_tarball(&srv, &repo, "alpha", "1.0.0").await.unwrap(),
        alpha
    );
    assert_eq!(
        npm_tarball(&srv, &repo, "@acme/ui", "1.0.0").await.unwrap(),
        ui
    );
    assert_eq!(source.npm_downloads(reg, "alpha", "1.0.0"), 1);
    let (created, _) = times(&srv, &repo, "alpha", "1.0.0").await;
    assert_eq!(created, parse_time("2020-01-02T03:04:05.678Z"));
    let (created, _) = times(&srv, &repo, "legacy", "0.1.0").await;
    assert_eq!(created, parse_time("2015-01-01T00:00:00Z"));
    let doc = packument(&srv, &repo, "alpha").await;
    assert_eq!(
        doc["dist-tags"],
        json!({"latest": "1.1.0", "next": "2.0.0-beta.1"})
    );
    assert_eq!(doc["versions"]["1.0.0"]["deprecated"], "use 1.1.0");
    assert!(doc["versions"]["1.1.0"].get("deprecated").is_none());
    assert_eq!(
        parse_time(doc["time"]["1.1.0"].as_str().unwrap()),
        parse_time("2021-01-01T00:00:00Z")
    );
    assert_eq!(
        doc["versions"]["1.0.0"]["dist"]["integrity"],
        forge_format_npm::integrity::Digests::of(&alpha[..])
            .unwrap()
            .integrity()
    );
    let doc = packument(&srv, &repo, "@acme/ui").await;
    assert_eq!(doc["dist-tags"], json!({"latest": "1.0.0"}));
    let tag = item_of(&srv, &repo, id, "alpha", "next").await;
    assert_eq!(tag["kind"], "tag");
    assert_eq!(tag["detail"], "points at 2.0.0-beta.1");

    // The source moves on: a new version becomes latest, a version is
    // deprecated.
    let newer = tgz("alpha", "1.2.0", "four");
    source.npm_version(
        reg,
        "alpha",
        "1.2.0",
        newer.clone(),
        "2024-02-03T04:05:06.000Z",
    );
    source.npm_tag(reg, "alpha", "latest", "1.2.0");
    source.npm(reg, |r| {
        r.packages
            .get_mut("@acme/ui")
            .unwrap()
            .get_mut("1.0.0")
            .unwrap()
            .deprecated = Some("gone".into())
    });
    let again = start(&srv, &repo, from(source.npm_url(reg))).await;
    let done = run(&srv, &repo, again).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["found"], 10, "{done}");
    assert_eq!(done["progress"]["imported"], 1, "{done}");
    assert_eq!(done["progress"]["replaced"], 1, "the tag the source moved");
    assert_eq!(done["progress"]["identical"], 8, "{done}");
    // Only the new version is downloaded, and the one the registry lists no
    // SHA-512 of, to compare.
    assert_eq!(source.npm_downloads(reg, "alpha", "1.0.0"), 1);
    assert_eq!(source.npm_downloads(reg, "alpha", "1.2.0"), 1);
    assert_eq!(source.npm_downloads(reg, "@acme/ui", "1.0.0"), 1);
    assert_eq!(source.npm_downloads(reg, "legacy", "0.1.0"), 2);
    assert_eq!(
        npm_tarball(&srv, &repo, "alpha", "1.2.0").await.unwrap(),
        newer
    );
    let doc = packument(&srv, &repo, "alpha").await;
    assert_eq!(doc["dist-tags"]["latest"], "1.2.0");
    let moved = item_of(&srv, &repo, again, "alpha", "latest").await;
    assert_eq!(moved["state"], "replaced");
    assert_eq!(moved["detail"], "moved from 1.1.0 to 1.2.0");
    let doc = packument(&srv, &repo, "@acme/ui").await;
    assert_eq!(doc["versions"]["1.0.0"]["deprecated"], "gone");
    let deprecated = item_of(&srv, &repo, again, "@acme/ui", "1.0.0").await;
    assert_eq!(
        (deprecated["state"].as_str(), deprecated["detail"].as_str()),
        (Some("identical"), Some("deprecated: gone"))
    );

    // Forge's own changes: a dist-tag pointed elsewhere and a deprecation
    // lifted, in Forge. A run that skips conflicts keeps them, and says so.
    let repo_id = repository_id(&srv, &repo).await;
    sqlx::query!(
        "UPDATE package_tag SET version = '1.0.0' WHERE repository_id = $1 AND package = 'alpha' AND tag = 'next'",
        repo_id
    )
    .execute(&srv.pool)
    .await
    .unwrap();
    sqlx::query!(
        "UPDATE component SET deprecation = NULL WHERE repository_id = $1 AND name = 'alpha' AND version = '1.0.0'",
        repo_id
    )
    .execute(&srv.pool)
    .await
    .unwrap();
    let skipped = start(&srv, &repo, from(source.npm_url(reg))).await;
    let done = run(&srv, &repo, skipped).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["conflict"], 2, "{done}");
    let tag = item_of(&srv, &repo, skipped, "alpha", "next").await;
    assert_eq!(
        tag["detail"],
        "Forge points it at 1.0.0; the source at 2.0.0-beta.1"
    );
    let version = item_of(&srv, &repo, skipped, "alpha", "1.0.0").await;
    assert_eq!(version["state"], "conflict");
    assert!(
        version["detail"]
            .as_str()
            .unwrap()
            .contains("Forge no longer does"),
        "{version}"
    );
    let doc = packument(&srv, &repo, "alpha").await;
    assert_eq!(doc["dist-tags"]["next"], "1.0.0");
    assert!(doc["versions"]["1.0.0"].get("deprecated").is_none());

    // With overwrite, the source's.
    let mut overwrite = from(source.npm_url(reg));
    overwrite["on_conflict"] = json!("overwrite");
    let overwritten = start(&srv, &repo, overwrite).await;
    let done = run(&srv, &repo, overwritten).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["conflict"], 0, "{done}");
    assert_eq!(done["progress"]["replaced"], 1, "{done}");
    let doc = packument(&srv, &repo, "alpha").await;
    assert_eq!(doc["dist-tags"]["next"], "2.0.0-beta.1");
    assert_eq!(doc["versions"]["1.0.0"]["deprecated"], "use 1.1.0");
    assert_eq!(source.npm_downloads(reg, "alpha", "1.0.0"), 1);
}

#[tokio::test]
async fn npm_import_walks_all_where_the_search_lists_nothing_and_checks_every_tarball() {
    let srv = forge().await;
    let source = Source::start().await;
    // Nexus: a search without a text finds nothing, `/-/all` lists all.
    let reg = "npm-nexus";
    source.npm(reg, |r| {
        r.search = NpmSearch::Nothing;
        r.all = true;
    });
    for (name, version) in [
        ("@acme/core", "0.1.0"),
        ("@acme/ui", "1.0.0"),
        ("zeta", "1.0.0"),
    ] {
        source.npm_version(
            reg,
            name,
            version,
            tgz(name, version, name),
            "2022-02-02T00:00:00.000Z",
        );
        source.npm_tag(reg, name, "latest", version);
    }
    let legacy = tgz("legacy", "0.1.0", "old");
    source.npm_version(
        reg,
        "legacy",
        "0.1.0",
        legacy.clone(),
        "2015-01-01T00:00:00.000Z",
    );
    source.npm(reg, |r| {
        r.packages
            .get_mut("legacy")
            .unwrap()
            .get_mut("0.1.0")
            .unwrap()
            .integrity = false
    });
    // Two tarballs the registry serves corrupt: one listed with its
    // integrity, one with its shasum alone.
    source.with(|s| {
        s.corrupt.insert(
            format!("npm/{reg}/zeta/1.0.0"),
            tgz("zeta", "1.0.0", "tampered"),
        );
        s.corrupt.insert(
            format!("npm/{reg}/legacy/0.1.0"),
            tgz("legacy", "0.1.0", "tampered"),
        );
    });

    let repo = repo_name("npm-all");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let id = start(&srv, &repo, from(source.npm_url(reg))).await;
    let queued = get_import(&srv, &repo, id).await;
    assert_eq!(queued["listing"], "all");
    assert_eq!(queued["source_total"], 4);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    // Four versions and three tags; zeta's version, and with it its tag,
    // and legacy's version failed.
    assert_eq!(done["progress"]["found"], 7, "{done}");
    assert_eq!(done["progress"]["imported"], 4, "{done}");
    assert_eq!(done["progress"]["failed"], 3, "{done}");
    let failed = items(&srv, &repo, id, Some("failed")).await;
    let detail = |name: &str, version: &str| {
        failed
            .iter()
            .find(|i| i["name"] == name && i["version"] == version)
            .unwrap_or_else(|| panic!("{failed:?}"))["detail"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(
        detail("zeta", "1.0.0").contains("does not match the SHA-512 the registry lists"),
        "{failed:?}"
    );
    assert!(
        detail("legacy", "0.1.0").contains("dist.shasum"),
        "{failed:?}"
    );
    assert_eq!(detail("zeta", "latest"), "version 1.0.0 is not in Forge");
    assert!(npm_tarball(&srv, &repo, "zeta", "1.0.0").await.is_none());
    assert!(npm_tarball(&srv, &repo, "@acme/core", "0.1.0")
        .await
        .is_some());

    // Retried once the registry serves them right: the versions, then the tag.
    source.with(|s| s.corrupt.clear());
    let resp = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports/{id}/resume"),
        Some(json!({"retry_failed": true, "password": PASSWORD})),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["failed"], 0, "{done}");
    assert_eq!(done["progress"]["imported"], 7, "{done}");
    assert_eq!(
        npm_tarball(&srv, &repo, "legacy", "0.1.0").await.unwrap(),
        legacy
    );
    assert_eq!(
        packument(&srv, &repo, "zeta").await["dist-tags"]["latest"],
        "1.0.0"
    );
}

#[tokio::test]
async fn npm_import_fails_a_version_the_registry_lists_no_checksum_for() {
    let srv = forge().await;
    let source = Source::start().await;
    let reg = "npm-unchecked";
    for (name, version) in [("alpha", "1.0.0"), ("bare", "0.1.0")] {
        source.npm_version(
            reg,
            name,
            version,
            tgz(name, version, name),
            "2022-02-02T00:00:00.000Z",
        );
        source.npm_tag(reg, name, "latest", version);
    }
    // No SHA-512, no `dist.integrity`, no `dist.shasum`.
    source.npm(reg, |r| {
        let v = r
            .packages
            .get_mut("bare")
            .unwrap()
            .get_mut("0.1.0")
            .unwrap();
        v.integrity = false;
        v.shasum = false;
    });

    let repo = repo_name("npm-unchecked");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let id = start(&srv, &repo, from(source.npm_url(reg))).await;
    let done = run(&srv, &repo, id).await;
    // The rest of the import goes on: alpha's version and tag are imported;
    // bare's version fails, and with it its tag.
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["found"], 4, "{done}");
    assert_eq!(done["progress"]["imported"], 2, "{done}");
    assert_eq!(done["progress"]["failed"], 2, "{done}");
    let version = item_of(&srv, &repo, id, "bare", "0.1.0").await;
    assert_eq!(version["state"], "failed", "{version}");
    assert!(
        version["detail"]
            .as_str()
            .unwrap()
            .contains("the registry lists no checksum for it"),
        "{version}"
    );
    assert!(npm_tarball(&srv, &repo, "bare", "0.1.0").await.is_none());
    assert!(npm_tarball(&srv, &repo, "alpha", "1.0.0").await.is_some());
}

#[tokio::test]
async fn npm_preflight_names_scopes_conflicts_and_the_dry_run() {
    let srv = forge().await;
    let source = Source::start().await;
    // Verdaccio: a search needs a text, and there is no `/-/all`.
    let reg = "npm-verdaccio";
    source.npm(reg, |r| r.search = NpmSearch::Refused);
    for (name, version) in [
        ("@acme/core", "0.1.0"),
        ("@acme/ui", "1.0.0"),
        ("@other/x", "1.0.0"),
        ("alpha", "1.0.0"),
    ] {
        source.npm_version(
            reg,
            name,
            version,
            tgz(name, version, name),
            "2022-02-02T00:00:00.000Z",
        );
        source.npm_tag(reg, name, "latest", version);
    }
    let repo = repo_name("npm-named");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let attempt = |body: Value| {
        let srv = &srv;
        let repo = repo.clone();
        async move {
            let resp = admin(
                srv,
                reqwest::Method::POST,
                &format!("/admin/repositories/{repo}/imports"),
                Some(body),
            )
            .await;
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };
    let (status, text) = attempt(from(source.npm_url(reg))).await;
    assert_eq!(status, 400);
    assert!(text.contains("lists no packages"), "{text}");
    let mut wrong = from(source.npm_url(reg));
    wrong["password"] = json!("wrong");
    wrong["names"] = json!(["alpha"]);
    let (status, text) = attempt(wrong).await;
    assert_eq!(status, 400);
    assert!(text.contains("refused the credentials"), "{text}");
    let mut invalid = from(source.npm_url(reg));
    invalid["names"] = json!(["alpha", "../admin"]);
    let (status, text) = attempt(invalid).await;
    assert_eq!(status, 400);
    assert!(text.contains("../admin"), "{text}");

    // Named packages and scopes; a scope's packages come from the search
    // for it. A dry run downloads nothing.
    let mut named = from(source.npm_url(reg));
    named["names"] = json!(["@acme", "alpha", "missing", "@nobody/*"]);
    named["dry_run"] = json!(true);
    let id = start(&srv, &repo, named.clone()).await;
    let queued = get_import(&srv, &repo, id).await;
    assert_eq!(queued["listing"], "names");
    assert_eq!(
        queued["names"],
        json!(["@acme", "alpha", "missing", "@nobody"])
    );
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["planned"], 6, "{done}");
    assert_eq!(done["progress"]["failed"], 2, "{done}");
    let failed = items(&srv, &repo, id, Some("failed")).await;
    let details: BTreeMap<String, String> = failed
        .iter()
        .map(|i| {
            (
                i["name"].as_str().unwrap().to_string(),
                i["detail"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        details,
        BTreeMap::from([
            (
                "@nobody".to_string(),
                "the source has no package of this scope".to_string()
            ),
            (
                "missing".to_string(),
                "the source has no package of this name".to_string()
            ),
        ])
    );
    assert_eq!(source.npm_downloads(reg, "alpha", "1.0.0"), 0);
    assert!(npm_tarball(&srv, &repo, "alpha", "1.0.0").await.is_none());

    named["dry_run"] = json!(false);
    let id = start(&srv, &repo, named.clone()).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["progress"]["imported"], 6, "{done}");
    assert!(npm_tarball(&srv, &repo, "@acme/ui", "1.0.0")
        .await
        .is_some());
    assert_eq!(npm_get(&srv, &repo, "@other%2fx").await.status(), 404);

    // The source's alpha 1.0.0 is now another tarball: a dry run tells
    // from the checksums alone, a run skips and reports it.
    let other = tgz("alpha", "1.0.0", "republished");
    source.npm_version(
        reg,
        "alpha",
        "1.0.0",
        other.clone(),
        "2022-02-02T00:00:00.000Z",
    );
    named["names"] = json!(["alpha"]);
    named["dry_run"] = json!(true);
    let id = start(&srv, &repo, named.clone()).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["progress"]["conflict"], 1, "{done}");
    assert_eq!(done["progress"]["identical"], 1, "the tag: {done}");
    assert_eq!(source.npm_downloads(reg, "alpha", "1.0.0"), 1);
    named["dry_run"] = json!(false);
    let id = start(&srv, &repo, named.clone()).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["progress"]["conflict"], 1, "{done}");
    assert_eq!(
        item_of(&srv, &repo, id, "alpha", "1.0.0").await["detail"],
        "Forge has other bytes for this version"
    );
    assert_ne!(
        npm_tarball(&srv, &repo, "alpha", "1.0.0").await.unwrap(),
        other
    );
    named["on_conflict"] = json!("overwrite");
    let id = start(&srv, &repo, named).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["progress"]["replaced"], 1, "{done}");
    assert_eq!(
        npm_tarball(&srv, &repo, "alpha", "1.0.0").await.unwrap(),
        other
    );
}

/// The previous request form names a Nexus server and its npm repository.
#[tokio::test]
async fn npm_import_names_a_nexus_repository_in_the_previous_request_form() {
    let srv = forge().await;
    let source = Source::start().await;
    source.npm("npm-hosted", |r| {
        r.search = NpmSearch::Nothing;
        r.all = true;
    });
    source.npm_version(
        "npm-hosted",
        "alpha",
        "1.0.0",
        tgz("alpha", "1.0.0", "a"),
        "2022-02-02T00:00:00.000Z",
    );
    // A packument whose tarball is another version: refused, whatever its
    // checksums say.
    source.npm_version(
        "npm-hosted",
        "beta",
        "1.0.0",
        tgz("beta", "9.9.9", "b"),
        "2022-02-02T00:00:00.000Z",
    );
    let repo = repo_name("npm-nexus-form");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let mut body = from(source.url.clone());
    body["repository"] = json!("npm-hosted");
    let id = start(&srv, &repo, body).await;
    let queued = get_import(&srv, &repo, id).await;
    assert_eq!(queued["url"], source.npm_url("npm-hosted"));
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["imported"], 1, "{done}");
    assert_eq!(done["progress"]["failed"], 1, "{done}");
    let refused = item_of(&srv, &repo, id, "beta", "1.0.0").await;
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("the package is beta 9.9.9, not beta 1.0.0"),
        "{refused}"
    );
    assert_eq!(npm_get(&srv, &repo, "beta").await.status(), 404);
}

/// Set `repo`'s deployment policy.
async fn set_policy(srv: &TestServer, repo: &str, policy: &str) {
    let resp = admin(
        srv,
        reqwest::Method::PUT,
        &format!("/admin/repositories/{repo}"),
        Some(json!({"deployment_policy": policy})),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
}

#[tokio::test]
async fn an_import_into_a_read_only_repository_is_refused_and_one_queued_before_fails() {
    let srv = forge().await;
    let source = Source::start().await;
    source.nuget(
        "nuget-hosted",
        "Acme.Core",
        "1.0.0",
        make_nupkg("Acme.Core", "1.0.0"),
        "2021-01-01T00:00:00.000+00:00",
    );
    source.npm("npm-hosted", |r| {
        r.search = NpmSearch::Nothing;
        r.all = true;
    });
    source.npm_version(
        "npm-hosted",
        "alpha",
        "1.0.0",
        tgz("alpha", "1.0.0", "a"),
        "2022-02-02T00:00:00.000Z",
    );
    source.npm_tag("npm-hosted", "alpha", "latest", "1.0.0");

    for (format, url) in [
        ("nuget", source.feed_url("nuget-hosted")),
        ("npm", source.npm_url("npm-hosted")),
    ] {
        // Created read-only: the import is refused, and none is stored.
        let frozen = repo_name(&format!("{format}-frozen"));
        create_repo(
            &srv,
            json!({"name": frozen, "kind": "hosted", "format": format, "deployment_policy": "read_only"}),
        )
        .await;
        let resp = admin(
            &srv,
            reqwest::Method::POST,
            &format!("/admin/repositories/{frozen}/imports"),
            Some(from(url.clone())),
        )
        .await;
        assert_eq!(resp.status(), 409, "{format}");
        let text = resp.text().await.unwrap();
        assert!(text.contains("read_only"), "{format}: {text}");
        let listed: Value = admin(
            &srv,
            reqwest::Method::GET,
            &format!("/admin/repositories/{frozen}/imports"),
            None,
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(listed, json!([]), "{format}");

        // Frozen after the import was queued: the run fails, writing nothing.
        let repo = repo_name(&format!("{format}-freeze"));
        create_repo(
            &srv,
            json!({"name": repo, "kind": "hosted", "format": format}),
        )
        .await;
        let id = start(&srv, &repo, from(url)).await;
        set_policy(&srv, &repo, "read_only").await;
        let done = run(&srv, &repo, id).await;
        assert_eq!(done["state"], "failed", "{format}: {done}");
        assert!(
            done["last_error"].as_str().unwrap().contains("read_only"),
            "{format}: {done}"
        );
        assert!(items(&srv, &repo, id, None).await.is_empty(), "{format}");
        match format {
            "nuget" => assert!(nupkg(&srv, &repo, "Acme.Core", "1.0.0").await.is_none()),
            _ => assert_eq!(npm_get(&srv, &repo, "alpha").await.status(), 404),
        }
    }
}

/// Issue #777: a listing larger than `proxy.max_metadata_bytes` is the same
/// on every try. The preflight refuses it with a 400 that names the limit,
/// its setting and the other way (naming what to import), not a 502 "the
/// source is unreachable"; the worker fails at once with the same message.
#[tokio::test]
async fn a_listing_larger_than_forge_reads_fails_at_once_and_says_what_to_do() {
    let srv = common::start_with(
        common::fresh_pool().await,
        ServerOpts {
            bootstrap_admin: Some((
                format!("admin{}@example.com", common::unique()),
                "adminpw".into(),
            )),
            extra_toml: Some("[proxy]\nmax_metadata_bytes = 8192\n".into()),
            ..Default::default()
        },
    )
    .await;
    let source = Source::start().await;
    let reg = "npm-large";
    source.npm(reg, |r| {
        r.search = NpmSearch::Nothing;
        r.all = true;
        r.all_padding = 16_384;
    });
    source.npm_version(
        reg,
        "alpha",
        "1.0.0",
        tgz("alpha", "1.0.0", "alpha"),
        "2022-02-02T00:00:00.000Z",
    );
    let repo = repo_name("npm-large");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let all = format!("/repository/{reg}/-/all");
    let says_what_to_do = |text: &str| {
        assert!(!text.contains("unreachable"), "{text}");
        assert!(
            text.contains(&format!(
                "{}{all} is larger than the 8192 bytes",
                source.url
            )),
            "{text}"
        );
        assert!(text.contains("`proxy.max_metadata_bytes`"), "{text}");
        assert!(
            text.contains("name the packages or scopes to import instead"),
            "{text}"
        );
    };

    // The preflight.
    let resp = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{repo}/imports"),
        Some(from(source.npm_url(reg))),
    )
    .await;
    let (status, text) = (resp.status(), resp.text().await.unwrap());
    assert_eq!(status, 400, "{text}");
    says_what_to_do(&text);
    assert_eq!(source.hits(&all), 1);

    // The worker: the listing grew after the import was created.
    source.npm(reg, |r| r.all_padding = 0);
    let id = start(&srv, &repo, from(source.npm_url(reg))).await;
    source.npm(reg, |r| r.all_padding = 16_384);
    let before = source.hits(&all);
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "failed", "{done}");
    says_what_to_do(done["last_error"].as_str().unwrap_or_default());
    assert_eq!(source.hits(&all) - before, 1, "read once, not retried");
}

/// Issue #777: a redirect that does not end, and a link-local target, are
/// the same on every try: a 400 of the preflight that names the URL, and for
/// the worker an item that fails at once, where the import went on retrying
/// "the source is unreachable".
#[tokio::test]
async fn endless_redirects_and_a_refused_target_fail_at_once_and_name_the_url() {
    let srv = forge().await;
    let source = Source::start().await;
    let repo = repo_name("npm-redirects");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "npm"}),
    )
    .await;
    let attempt = |url: String| {
        let srv = &srv;
        let repo = &repo;
        async move {
            let resp = admin(
                srv,
                reqwest::Method::POST,
                &format!("/admin/repositories/{repo}/imports"),
                Some(from(url)),
            )
            .await;
            (resp.status().as_u16(), resp.text().await.unwrap())
        }
    };

    // The preflight: the registry's ping redirects to itself.
    let looping = "npm-looping";
    source.npm(looping, |_| {});
    let ping = format!("/repository/{looping}/-/ping");
    source.with(|s| s.redirecting.insert(ping.clone()));
    let (status, text) = attempt(source.npm_url(looping)).await;
    assert_eq!(status, 400, "{text}");
    assert!(!text.contains("unreachable"), "{text}");
    assert!(
        text.contains(&format!("{}{ping} redirects more than 5 times", source.url)),
        "{text}"
    );

    // The preflight: a cloud-metadata address is never requested.
    let (status, text) = attempt("http://169.254.169.254/repository/npm".into()).await;
    assert_eq!(status, 400, "{text}");
    assert!(!text.contains("unreachable"), "{text}");
    assert!(
        text.contains(
            "http://169.254.169.254/repository/npm/-/ping is a link-local or cloud-metadata \
             address"
        ),
        "{text}"
    );

    // The worker: a named package whose packument redirects to itself is an
    // item that fails, read once; the other names go on.
    let reg = "npm-one-loops";
    for name in ["alpha", "beta"] {
        source.npm_version(
            reg,
            name,
            "1.0.0",
            tgz(name, "1.0.0", name),
            "2022-02-02T00:00:00.000Z",
        );
        source.npm_tag(reg, name, "latest", "1.0.0");
    }
    let beta = format!("/repository/{reg}/beta");
    source.with(|s| s.redirecting.insert(beta.clone()));
    let mut body = from(source.npm_url(reg));
    body["names"] = json!(["alpha", "beta"]);
    let id = start(&srv, &repo, body).await;
    let done = run(&srv, &repo, id).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["progress"]["failed"], 1, "{done}");
    let detail = failure_of(&srv, &repo, id, "beta").await;
    assert!(
        detail.contains(&format!("{}{beta} redirects more than 5 times", source.url)),
        "{detail}"
    );
    // The request and its five redirects, once.
    assert_eq!(source.hits(&beta), 6, "not retried");
    assert!(npm_tarball(&srv, &repo, "alpha", "1.0.0").await.is_some());
}
