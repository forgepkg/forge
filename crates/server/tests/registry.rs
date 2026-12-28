//! Integration tests of the Docker / OCI registry (`/v2`): the token
//! service, hosted push/pull, tags, referrers and deletes, authorization,
//! groups, proxies against a mock upstream registry, admin validation, blob
//! GC and image retention. Requires Docker (Postgres + versitygw via the
//! shared harness), or `FORGE_TEST_DATABASE_URL` / `FORGE_TEST_S3_ENDPOINT`.
//!
//! The full distribution-spec conformance suite and the real `docker` CLI
//! run in CI against a live server (`.github/scripts/oci-conformance.sh`).

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use common::{unique, TestServer};
use futures_util::StreamExt as _;
use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use serde_json::{json, Value};
use sha2::Digest as _;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

fn sha(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
}

/// An image config naming a platform, and a manifest over it.
fn image(config: &[u8], layers: &[&[u8]]) -> Vec<u8> {
    json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": OCI_CONFIG, "digest": sha(config), "size": config.len()},
        "layers": layers.iter().map(|l| json!({"mediaType": LAYER, "digest": sha(l), "size": l.len()})).collect::<Vec<_>>(),
    })
    .to_string()
    .into_bytes()
}

fn config(arch: &str) -> Vec<u8> {
    json!({"architecture": arch, "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}})
        .to_string()
        .into_bytes()
}

// ── Test client ─────────────────────────────────────────────────────────────

/// A registry client following Docker's token flow.
struct Oci {
    base: String,
    client: reqwest::Client,
    creds: Option<(String, String)>,
}

impl Oci {
    fn new(srv: &TestServer, creds: Option<(String, String)>) -> Self {
        Oci {
            base: srv.base_url.clone(),
            client: srv.client(),
            creds,
        }
    }

    /// A registry token for `scopes`.
    async fn token(&self, scopes: &[String]) -> String {
        let mut req = self
            .client
            .get(format!("{}/v2/token", self.base))
            .query(&[("service", "test.local")]);
        for scope in scopes {
            req = req.query(&[("scope", scope)]);
        }
        if let Some((u, p)) = &self.creds {
            req = req.basic_auth(u, Some(p));
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), 200, "token request");
        let body: Value = resp.json().await.unwrap();
        body["token"].as_str().unwrap().to_string()
    }

    async fn bearer(&self, name: &str, actions: &str) -> String {
        format!(
            "Bearer {}",
            self.token(&[format!("repository:{name}:{actions}")]).await
        )
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        actions: &str,
        name: &str,
    ) -> reqwest::RequestBuilder {
        let auth = self.bearer(name, actions).await;
        self.client
            .request(method, format!("{}{path}", self.base))
            .header(AUTHORIZATION, auth)
    }

    /// Push a blob in one request (`POST …?digest=`); returns its digest.
    async fn push_blob(&self, name: &str, bytes: &[u8]) -> String {
        let digest = sha(bytes);
        let resp = self
            .request(
                Method::POST,
                &format!("/v2/{name}/blobs/uploads/"),
                "pull,push",
                name,
            )
            .await
            .query(&[("digest", &digest)])
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201, "monolithic blob push");
        assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());
        digest
    }

    /// Push a blob in chunks (`POST`, `PATCH`…, `PUT ?digest=`).
    async fn push_blob_chunked(&self, name: &str, chunks: &[&[u8]]) -> String {
        let all: Vec<u8> = chunks.concat();
        let digest = sha(&all);
        let auth = self.bearer(name, "pull,push").await;
        let resp = self
            .client
            .post(format!("{}/v2/{name}/blobs/uploads/", self.base))
            .header(AUTHORIZATION, &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 202);
        let mut location = resp.headers()[LOCATION].to_str().unwrap().to_string();
        let mut offset = 0usize;
        for chunk in chunks {
            let resp = self
                .client
                .patch(format!("{}{location}", self.base))
                .header(AUTHORIZATION, &auth)
                .header(
                    "content-range",
                    format!("{}-{}", offset, offset + chunk.len() - 1),
                )
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(chunk.to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 202, "chunk");
            offset += chunk.len();
            assert_eq!(
                resp.headers()["range"],
                format!("0-{}", offset - 1).as_str()
            );
            location = resp.headers()[LOCATION].to_str().unwrap().to_string();
        }
        let resp = self
            .client
            .put(format!("{}{location}", self.base))
            .header(AUTHORIZATION, &auth)
            .query(&[("digest", &digest)])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201, "chunked upload finish");
        digest
    }

    async fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        media_type: &str,
        body: &[u8],
    ) -> reqwest::Response {
        self.request(
            Method::PUT,
            &format!("/v2/{name}/manifests/{reference}"),
            "pull,push",
            name,
        )
        .await
        .header(CONTENT_TYPE, media_type)
        .body(body.to_vec())
        .send()
        .await
        .unwrap()
    }

    /// Push a single-platform image (`arch`) with one layer under `tag`;
    /// returns the manifest digest.
    async fn push_image(&self, name: &str, tag: &str, arch: &str, layer: &[u8]) -> String {
        let cfg = config(arch);
        self.push_blob(name, &cfg).await;
        self.push_blob(name, layer).await;
        let manifest = image(&cfg, &[layer]);
        let resp = self.put_manifest(name, tag, OCI_MANIFEST, &manifest).await;
        assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
        sha(&manifest)
    }

    async fn get(&self, name: &str, path: &str) -> reqwest::Response {
        self.request(Method::GET, &format!("/v2/{name}/{path}"), "pull", name)
            .await
            .send()
            .await
            .unwrap()
    }

    async fn head(&self, name: &str, path: &str) -> reqwest::Response {
        self.request(Method::HEAD, &format!("/v2/{name}/{path}"), "pull", name)
            .await
            .send()
            .await
            .unwrap()
    }

    /// A `HEAD` with a push token, as `docker push` asks whether the image
    /// has a layer already.
    async fn head_to_push(&self, name: &str, path: &str) -> reqwest::Response {
        self.request(
            Method::HEAD,
            &format!("/v2/{name}/{path}"),
            "pull,push",
            name,
        )
        .await
        .send()
        .await
        .unwrap()
    }

    async fn delete(&self, name: &str, path: &str) -> reqwest::Response {
        self.request(
            Method::DELETE,
            &format!("/v2/{name}/{path}"),
            "delete",
            name,
        )
        .await
        .send()
        .await
        .unwrap()
    }
}

// ── Admin helpers ───────────────────────────────────────────────────────────

async fn admin_post(srv: &TestServer, path: &str, body: Value) -> reqwest::Response {
    let (u, p) = srv.admin_basic();
    srv.client()
        .post(format!("{}{path}", srv.base_url))
        .basic_auth(u, Some(p))
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn admin_put(srv: &TestServer, path: &str, body: Value) -> reqwest::Response {
    let (u, p) = srv.admin_basic();
    srv.client()
        .put(format!("{}{path}", srv.base_url))
        .basic_auth(u, Some(p))
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn create_repo(srv: &TestServer, body: Value) -> Value {
    let resp = admin_post(srv, "/admin/repositories", body).await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    resp.json().await.unwrap()
}

/// A docker repository name unique to this test binary run (and across
/// runs against one external database).
fn repo_name(prefix: &str) -> String {
    format!("{prefix}-{}-{}", std::process::id(), unique())
}

/// A user and an API token for it.
async fn user_with_token(srv: &TestServer) -> (String, String, i64) {
    let username = format!("dev{}x{}@example.com", std::process::id(), unique());
    let id = srv
        .create_user(&username, "pw-pw-pw-pw-pw", "roles_only")
        .await;
    let token: Value = admin_post(
        srv,
        &format!("/admin/users/{id}/tokens"),
        json!({"name": "t"}),
    )
    .await
    .json()
    .await
    .unwrap();
    (username, token["token"].as_str().unwrap().to_string(), id)
}

/// Grant `level` on `repo` to the user (through a fresh role).
async fn grant(srv: &TestServer, user_id: i64, repo: &str, level: &str) {
    let role: Value = admin_post(
        srv,
        "/admin/roles",
        json!({"name": format!("role{}x{}", std::process::id(), unique())}),
    )
    .await
    .json()
    .await
    .unwrap();
    let role_id = role["id"].as_i64().unwrap();
    let resp = admin_put(
        srv,
        &format!("/admin/roles/{role_id}/grants"),
        json!({"repository": repo, "level": level}),
    )
    .await;
    assert!(resp.status().is_success(), "grant: {}", resp.status());
    let resp = admin_put(
        srv,
        &format!("/admin/users/{user_id}/roles"),
        json!({"role_id": role_id}),
    )
    .await;
    assert!(resp.status().is_success(), "assign: {}", resp.status());
}

async fn admin_oci(srv: &TestServer) -> Oci {
    let token = srv.admin_token().await;
    Oci::new(srv, Some((srv.admin_user.clone().unwrap(), token)))
}

// ── Token service ───────────────────────────────────────────────────────────

#[tokio::test]
async fn version_check_challenges_and_tokens_authenticate() {
    let srv = common::start().await;
    let client = srv.client();

    let resp = client
        .get(format!("{}/v2/", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(
        resp.headers()["docker-distribution-api-version"],
        "registry/2.0"
    );
    let challenge = resp.headers()[WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.starts_with("Bearer realm=\"http://test.local/v2/token\""),
        "{challenge}"
    );
    assert!(challenge.contains("service=\"test.local\""), "{challenge}");

    // `docker login`: Basic with an API token gets a token; the token signs in.
    let oci = admin_oci(&srv).await;
    let token = oci.token(&[]).await;
    let resp = client
        .get(format!("{}/v2/", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Wrong credentials: 401 with the registry's challenge.
    let resp = client
        .get(format!("{}/v2/token", srv.base_url))
        .query(&[("account", "nobody"), ("service", "test.local")])
        .basic_auth("nobody", Some("wrong"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert!(resp.headers().contains_key(WWW_AUTHENTICATE));
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["errors"][0]["code"], "UNAUTHORIZED");

    // `account` without credentials: a login that must fail.
    let resp = client
        .get(format!("{}/v2/token", srv.base_url))
        .query(&[("account", "admin")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // A tampered token is refused with an invalid_token challenge.
    let resp = client
        .get(format!("{}/v2/", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {}x", token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert!(resp.headers()[WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .contains("invalid_token"));

    // A registry token is no credential for the rest of the API.
    let resp = client
        .get(format!("{}/admin/repositories", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

/// One token request names at most `MAX_SCOPES` repositories, so an
/// anonymous caller cannot make it run thousands of lookups; a repository
/// named again is one scope, with its actions merged (#200).
#[tokio::test]
async fn token_requests_name_a_bounded_number_of_repositories() {
    use base64::Engine;
    let srv = common::start().await;
    let max = forge_server::images::token::MAX_SCOPES;
    let request = |scopes: Vec<String>| {
        let mut req = srv
            .client()
            .get(format!("{}/v2/token", srv.base_url))
            .query(&[("service", "test.local")]);
        for scope in scopes {
            req = req.query(&[("scope", scope)]);
        }
        req.send()
    };
    let distinct = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("repository:team/app{i}:pull"))
            .collect()
    };

    let resp = request(distinct(max + 1)).await.unwrap();
    assert_eq!(resp.status(), 400);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["errors"][0]["code"], "UNSUPPORTED", "{body}");
    // Space-separated in one value counts the same.
    let resp = request(vec![distinct(max + 1).join(" ")]).await.unwrap();
    assert_eq!(resp.status(), 400);

    assert_eq!(request(distinct(max)).await.unwrap().status(), 200);

    // The same repository a thousand times is one scope.
    let mut repeated = vec!["repository:team/app:push".to_string(); 1000];
    repeated.push("repository:team/app:pull,bogus".into());
    let resp = request(repeated).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    let jwt = body["token"].as_str().unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(jwt.split('.').nth(1).unwrap())
        .unwrap();
    let claims: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(claims["access"].as_array().unwrap().len(), 1, "{claims}");
    assert_eq!(claims["access"][0]["name"], "team/app");
}

#[tokio::test]
async fn tokens_grant_only_what_rbac_allows() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let (user, secret, user_id) = user_with_token(&srv).await;
    grant(&srv, user_id, &repo, "read").await;

    let decode = |jwt: &str| -> Value {
        use base64::Engine;
        let payload = jwt.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap()
    };
    let reader = Oci::new(&srv, Some((user.clone(), secret.clone())));
    let jwt = reader
        .token(&[
            format!("repository:{repo}/app:pull,push,delete"),
            "repository:unknown-repo/app:pull".to_string(),
        ])
        .await;
    let claims = decode(&jwt);
    assert_eq!(claims["access"][0]["actions"], json!(["pull"]));
    assert_eq!(claims["access"][1]["actions"], json!([]));

    // A push with that token: the permission is missing, not just the
    // scope, so the answer is DENIED.
    let resp = reader
        .put_manifest(
            &format!("{repo}/app"),
            "1",
            OCI_MANIFEST,
            &image(b"{}", &[]),
        )
        .await;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["errors"][0]["code"],
        "DENIED"
    );

    // Without credentials: a challenge naming the scope.
    let resp = srv
        .client()
        .get(format!("{}/v2/{repo}/app/tags/list", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let challenge = resp.headers()[WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.contains(&format!("scope=\"repository:{repo}/app:pull\"")),
        "{challenge}"
    );

    // A browser session never pushes, even an admin's.
    let session = srv
        .login(srv.admin_user.as_deref().unwrap(), "adminpw")
        .await;
    let resp = session
        .apply(
            srv.client()
                .post(format!("{}/v2/{repo}/app/blobs/uploads/", srv.base_url)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

/// #318: a holder of the built-in `writer` role pushes a new image to any
/// hosted docker repository (one created after the role was assigned too)
/// and pulls it, but deletes no tag or manifest: its registry tokens carry
/// `pull,push` and never `delete`.
#[tokio::test]
async fn a_writer_pushes_new_images_but_deletes_nothing() {
    let srv = common::start().await;
    let (user, secret, user_id) = user_with_token(&srv).await;
    let resp = admin_put(
        &srv,
        &format!("/admin/users/{user_id}/roles"),
        json!({"role": "writer"}),
    )
    .await;
    assert_eq!(resp.status(), 204);
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let writer = Oci::new(&srv, Some((user, secret)));
    let name = format!("{repo}/team/new-app");

    let digest = writer
        .push_image(&name, "1.0", "amd64", b"writer layer")
        .await;
    let resp = writer.get(&name, "manifests/1.0").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());

    let jwt = writer
        .token(&[format!("repository:{name}:pull,push,delete")])
        .await;
    let claims: Value = {
        use base64::Engine;
        let payload = jwt.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(claims["access"][0]["actions"], json!(["pull", "push"]));
    for reference in ["1.0", digest.as_str()] {
        let resp = writer
            .delete(&name, &format!("manifests/{reference}"))
            .await;
        assert_eq!(resp.status(), 403, "{reference}");
    }
    assert_eq!(writer.get(&name, "manifests/1.0").await.status(), 200);
}

// ── Hosted repositories ─────────────────────────────────────────────────────

#[tokio::test]
async fn hosted_push_pull_tags_and_deletes() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/team/app");

    let cfg = config("arm64");
    oci.push_blob(&name, &cfg).await;
    let layer: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let layer_digest = oci
        .push_blob_chunked(
            &name,
            &[&layer[..40_000], &layer[40_000..90_000], &layer[90_000..]],
        )
        .await;
    assert_eq!(layer_digest, sha(&layer));

    // A manifest naming a blob the image does not have is refused.
    let missing = image(&cfg, &[b"not pushed"]);
    let resp = oci
        .put_manifest(&name, "broken", OCI_MANIFEST, &missing)
        .await;
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["errors"][0]["code"],
        "MANIFEST_BLOB_UNKNOWN"
    );

    let manifest = image(&cfg, &[&layer]);
    let digest = sha(&manifest);
    let resp = oci
        .put_manifest(&name, "1.0", OCI_MANIFEST, &manifest)
        .await;
    assert_eq!(resp.status(), 201);
    assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());
    assert_eq!(
        resp.headers()[LOCATION],
        format!("/v2/{name}/manifests/{digest}").as_str()
    );
    for tag in ["1.1", "2.0", "latest"] {
        assert_eq!(
            oci.put_manifest(&name, tag, OCI_MANIFEST, &manifest)
                .await
                .status(),
            201
        );
    }

    // Pull by tag and by digest.
    for reference in ["1.0", digest.as_str()] {
        let resp = oci.get(&name, &format!("manifests/{reference}")).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()[CONTENT_TYPE], OCI_MANIFEST);
        assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());
        assert_eq!(resp.bytes().await.unwrap().as_ref(), manifest.as_slice());
    }
    // A blob, whole and by range.
    let resp = oci.get(&name, &format!("blobs/{layer_digest}")).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), layer.as_slice());
    let resp = oci
        .request(
            Method::GET,
            &format!("/v2/{name}/blobs/{layer_digest}"),
            "pull",
            &name,
        )
        .await
        .header("range", "bytes=10-19")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers()["content-range"],
        format!("bytes 10-19/{}", layer.len()).as_str()
    );
    assert_eq!(resp.bytes().await.unwrap().as_ref(), &layer[10..20]);

    // Tag listing with pagination.
    let resp = oci.get(&name, "tags/list?n=2").await;
    assert_eq!(resp.status(), 200);
    let link = resp.headers()["link"].to_str().unwrap().to_string();
    assert_eq!(
        link,
        format!("</v2/{name}/tags/list?n=2&last=1.1>; rel=\"next\"")
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body, json!({"name": name, "tags": ["1.0", "1.1"]}));
    let body: Value = oci
        .get(&name, "tags/list?n=2&last=1.1")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(body["tags"], json!(["2.0", "latest"]));

    // The platform was read from the config for display.
    let summary: Value = sqlx::query_scalar("SELECT summary FROM oci_manifest WHERE digest = $1")
        .bind(&digest)
        .fetch_one(&srv.pool)
        .await
        .unwrap();
    assert_eq!(summary["platform"], "linux/arm64");

    // Deleting a tag leaves the manifest; a referenced blob cannot go.
    assert_eq!(oci.delete(&name, "manifests/1.0").await.status(), 202);
    assert_eq!(oci.get(&name, "manifests/1.0").await.status(), 404);
    assert_eq!(
        oci.get(&name, &format!("manifests/{digest}"))
            .await
            .status(),
        200
    );
    assert_eq!(
        oci.delete(&name, &format!("blobs/{layer_digest}"))
            .await
            .status(),
        409
    );
    // Deleting the manifest removes every tag; then the blob may go.
    assert_eq!(
        oci.delete(&name, &format!("manifests/{digest}"))
            .await
            .status(),
        202
    );
    assert_eq!(oci.get(&name, "manifests/latest").await.status(), 404);
    assert_eq!(
        oci.delete(&name, &format!("blobs/{layer_digest}"))
            .await
            .status(),
        202
    );
    assert_eq!(
        oci.get(&name, &format!("blobs/{layer_digest}"))
            .await
            .status(),
        404
    );
}

/// A hosted docker repository's upload limit bounds every blob pushed to
/// it, in one request or in chunks.
#[tokio::test]
async fn the_repository_upload_limit_bounds_blob_pushes() {
    let srv = common::start().await;
    let repo = repo_name("small");
    let view = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker", "max_upload_bytes": 1024}),
    )
    .await;
    assert_eq!(view["max_upload_bytes"], 1024);
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");

    oci.push_blob(&name, &[1u8; 512]).await;
    let big = vec![2u8; 2048];
    let resp = oci
        .request(
            Method::POST,
            &format!("/v2/{name}/blobs/uploads/"),
            "pull,push",
            &name,
        )
        .await
        .query(&[("digest", sha(&big))])
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(big.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["errors"][0]["code"], "SIZE_INVALID");

    // In chunks: the second chunk takes the blob past the limit.
    let auth = oci.bearer(&name, "pull,push").await;
    let resp = oci
        .client
        .post(format!("{}/v2/{name}/blobs/uploads/", oci.base))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let location = resp.headers()[LOCATION].to_str().unwrap().to_string();
    let resp = oci
        .client
        .patch(format!("{}{location}", oci.base))
        .header(AUTHORIZATION, &auth)
        .header("content-range", "0-599")
        .body(vec![3u8; 600])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let location = resp.headers()[LOCATION].to_str().unwrap().to_string();
    let resp = oci
        .client
        .patch(format!("{}{location}", oci.base))
        .header(AUTHORIZATION, &auth)
        .header("content-range", "600-1199")
        .body(vec![3u8; 600])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
}

/// With the local blob cache, a blob pushed in several chunks is cached
/// once, assembled, without its chunks; one streamed in a single `PATCH`,
/// as docker, podman and containerd push a layer, is written through.
#[tokio::test]
async fn chunked_uploads_cache_the_blob_not_its_chunks() {
    let dir = tempfile::tempdir().unwrap();
    // A fixed size, and no free space to keep: the cache fills however full
    // the test machine's disk is.
    let srv = common::start_with(
        common::pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            extra_toml: Some(format!(
                "[blob_cache]\npath = {:?}\nmax_bytes = 1048576\nmin_free_bytes = 0\n",
                dir.path().join("cache").display().to_string()
            )),
            ..Default::default()
        },
    )
    .await;
    let cache = srv
        .state
        .blob_store
        .cache()
        .expect("the blob cache")
        .clone();
    let cached = |digest: &str| cache.contains(digest.trim_start_matches("sha256:"));
    let eventually_cached = |digest: String| {
        let cache = cache.clone();
        async move {
            for _ in 0..200 {
                if cache.contains(digest.trim_start_matches("sha256:")) {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            false
        }
    };
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");

    let chunks: Vec<Vec<u8>> = (0..3)
        .map(|i| format!("chunk {i} of a layer {}", unique()).into_bytes())
        .collect();
    let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
    let digest = oci.push_blob_chunked(&name, &refs).await;
    assert!(
        eventually_cached(digest.clone()).await,
        "the assembled blob"
    );
    for chunk in &chunks {
        assert!(!cached(&sha(chunk)), "a chunk stays out of the cache");
    }

    let layer = format!("a layer in one chunk {}", unique()).into_bytes();
    let digest = oci.push_blob_chunked(&name, &[&layer]).await;
    assert!(
        eventually_cached(digest).await,
        "a single chunk is the blob"
    );
}

#[tokio::test]
async fn bad_digests_and_out_of_order_chunks_are_refused() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");

    let resp = oci
        .request(
            Method::POST,
            &format!("/v2/{name}/blobs/uploads/"),
            "pull,push",
            &name,
        )
        .await
        .query(&[("digest", sha(b"something else"))])
        .body(b"content".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["errors"][0]["code"],
        "DIGEST_INVALID"
    );

    let manifest = image(b"{}", &[]);
    let resp = oci
        .put_manifest(&name, &sha(b"not the manifest"), OCI_MANIFEST, &manifest)
        .await;
    assert_eq!(resp.status(), 400);

    // A chunk that does not continue the upload: 416 with the current range.
    let auth = oci.bearer(&name, "pull,push").await;
    let resp = srv
        .client()
        .post(format!("{}/v2/{name}/blobs/uploads/", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap();
    let location = resp.headers()[LOCATION].to_str().unwrap().to_string();
    let resp = srv
        .client()
        .patch(format!("{}{location}", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .header("content-range", "5-9")
        .body(b"12345".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers()["range"], "0-0");
    // The session survives and can be cancelled.
    let resp = srv
        .client()
        .delete(format!("{}{location}", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let resp = srv
        .client()
        .get(format!("{}{location}", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn immutable_tags_refuse_moving_a_tag_but_latest_may_move() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker", "immutable_tags": true, "latest_mutable": true}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    oci.push_image(&name, "1.0", "amd64", b"layer one").await;
    oci.push_image(&name, "latest", "amd64", b"layer one").await;

    let cfg = config("amd64");
    oci.push_blob(&name, b"layer two").await;
    let other = image(&cfg, &[b"layer two"]);
    let resp = oci.put_manifest(&name, "1.0", OCI_MANIFEST, &other).await;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["errors"][0]["code"],
        "DENIED"
    );
    // Re-pushing the same manifest under the tag is fine; `latest` moves.
    assert_eq!(
        oci.put_manifest(&name, "1.0", OCI_MANIFEST, &image(&cfg, &[b"layer one"]))
            .await
            .status(),
        201
    );
    assert_eq!(
        oci.put_manifest(&name, "latest", OCI_MANIFEST, &other)
            .await
            .status(),
        201
    );
    let resp = oci.get(&name, "manifests/latest").await;
    assert_eq!(
        resp.headers()["docker-content-digest"],
        sha(&other).as_str()
    );
}

#[tokio::test]
async fn mutable_tags_name_the_tags_that_may_move_despite_immutable_tags() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker", "immutable_tags": true, "mutable_tags": ["base/*:10.*", " edge "]}),
    )
    .await;
    assert_eq!(created["mutable_tags"], json!(["base/*:10.*", "edge"]));
    assert_eq!(created["latest_mutable"], json!(false));
    let oci = admin_oci(&srv).await;
    let cfg = config("amd64");
    // Push `image:tag`, then another manifest under the same tag: the status
    // of the second push.
    let moved = |app: &'static str, tag: &'static str| {
        let (oci, cfg, name) = (&oci, &cfg, format!("{repo}/{app}"));
        async move {
            let layer = format!("layer {}", unique()).into_bytes();
            oci.push_image(&name, tag, "amd64", &layer).await;
            let layer = format!("layer {}", unique()).into_bytes();
            oci.push_blob(&name, &layer).await;
            let other = image(cfg, &[&layer]);
            let resp = oci.put_manifest(&name, tag, OCI_MANIFEST, &other).await;
            let status = resp.status().as_u16();
            let served = oci.get(&name, &format!("manifests/{tag}")).await;
            assert_eq!(
                served.headers()["docker-content-digest"] == sha(&other).as_str(),
                status == 201,
                "{name}:{tag}"
            );
            status
        }
    };
    for (app, tag, status) in [
        ("base/runtime", "10.0", 201),
        ("base/sdk/slim", "10.1", 201),
        ("base/runtime", "11.0", 403),
        ("app", "10.0", 403),
        ("app", "edge", 201),
        ("app", "latest", 403),
    ] {
        assert_eq!(moved(app, tag).await, status, "{app}:{tag}");
    }

    // An update replaces the list; one without it keeps it.
    let path = format!("/admin/repositories/{repo}");
    let put = |body: Value| {
        let (srv, path) = (&srv, &path);
        async move {
            let resp = admin_put(srv, path, body).await;
            assert_eq!(resp.status(), 200);
            resp.json::<Value>().await.unwrap()
        }
    };
    let view = put(json!({"mutable_tags": ["11.*"]})).await;
    assert_eq!(view["mutable_tags"], json!(["11.*"]));
    let view = put(json!({"online": true})).await;
    assert_eq!(view["mutable_tags"], json!(["11.*"]));
    assert_eq!(moved("other", "11.0").await, 201);
    assert_eq!(moved("other", "10.0").await, 403);
    let view = put(json!({"mutable_tags": []})).await;
    assert_eq!(view["mutable_tags"], json!([]));
    assert_eq!(moved("last", "11.0").await, 403);
}

#[tokio::test]
async fn multi_arch_index_and_referrers() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/multi");

    let amd = oci
        .push_image(&name, "amd64-only", "amd64", b"amd layer")
        .await;
    let arm = oci
        .push_image(&name, "arm64-only", "arm64", b"arm layer")
        .await;
    let index = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [
            {"mediaType": OCI_MANIFEST, "digest": amd, "size": 1, "platform": {"architecture": "amd64", "os": "linux"}},
            {"mediaType": OCI_MANIFEST, "digest": arm, "size": 1, "platform": {"architecture": "arm64", "os": "linux", "variant": "v8"}},
        ]
    })
    .to_string()
    .into_bytes();
    let resp = oci.put_manifest(&name, "1.0", OCI_INDEX, &index).await;
    assert_eq!(resp.status(), 201);
    let index_digest = sha(&index);

    // An index naming a manifest the image lacks is refused.
    let bad = json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [
        {"mediaType": OCI_MANIFEST, "digest": sha(b"nope"), "size": 1}
    ]})
    .to_string()
    .into_bytes();
    assert_eq!(
        oci.put_manifest(&name, "bad", OCI_INDEX, &bad)
            .await
            .status(),
        400
    );

    // A signature-like artifact referring to the index.
    let empty_cfg = b"{}";
    let sig = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": sha(empty_cfg), "size": 2},
        "layers": [],
        "subject": {"mediaType": OCI_INDEX, "digest": index_digest, "size": index.len()},
        "annotations": {"dev.cosignproject.cosign/signature": "MEUCIQ"}
    })
    .to_string()
    .into_bytes();
    // The empty config need not have been uploaded.
    let resp = oci
        .put_manifest(&name, &sha(&sig), OCI_MANIFEST, &sig)
        .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let resp = oci
        .put_manifest(&name, &sha(&sig), OCI_MANIFEST, &sig)
        .await;
    assert_eq!(resp.headers()["oci-subject"], index_digest.as_str());

    let resp = oci.get(&name, &format!("referrers/{index_digest}")).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()[CONTENT_TYPE], OCI_INDEX);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(body["manifests"][0]["digest"], sha(&sig));
    assert_eq!(
        body["manifests"][0]["artifactType"],
        "application/vnd.dev.cosign.artifact.sig.v1+json"
    );
    assert_eq!(
        body["manifests"][0]["annotations"]["dev.cosignproject.cosign/signature"],
        "MEUCIQ"
    );
    let filtered = oci
        .get(
            &name,
            &format!("referrers/{index_digest}?artifactType=application/other"),
        )
        .await;
    assert_eq!(filtered.headers()["oci-filters-applied"], "artifactType");
    assert_eq!(
        filtered.json::<Value>().await.unwrap()["manifests"],
        json!([])
    );

    // The browse API shows the index with its platforms.
    let session = srv
        .login(srv.admin_user.as_deref().unwrap(), "adminpw")
        .await;
    let detail: Value = session
        .apply(
            srv.client()
                .get(format!("{}/browse/images/{repo}/multi", srv.base_url)),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tag = detail["tags"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tag"] == "1.0")
        .unwrap();
    assert_eq!(tag["platforms"], json!(["linux/amd64", "linux/arm64/v8"]));
    assert_eq!(detail["pull_name"], format!("test.local/{repo}/multi"));
}

/// `DELETE /admin/repositories/<name>/images` (the web UI's image page,
/// #509): a tag, a manifest with the platform manifests and referrers only it
/// kept, and a whole image of a hosted repository; once its images are gone,
/// the repository can be deleted.
#[tokio::test]
async fn admins_delete_tags_manifests_and_images() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/team/app");
    let path = format!("/admin/repositories/{repo}/images");
    let delete = |query: Vec<(&'static str, String)>| {
        let (srv, path) = (&srv, &path);
        async move {
            let (u, p) = srv.admin_basic();
            srv.client()
                .delete(format!("{}{path}", srv.base_url))
                .basic_auth(u, Some(p))
                .query(&query)
                .send()
                .await
                .unwrap()
        }
    };
    let image = || ("image", "team/app".to_string());

    let amd = oci.push_image(&name, "amd64", "amd64", b"amd layer").await;
    let arm = oci.push_image(&name, "arm64", "arm64", b"arm layer").await;
    let index = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [
            {"mediaType": OCI_MANIFEST, "digest": amd, "size": 1, "platform": {"architecture": "amd64", "os": "linux"}},
            {"mediaType": OCI_MANIFEST, "digest": arm, "size": 1, "platform": {"architecture": "arm64", "os": "linux"}},
        ]
    })
    .to_string()
    .into_bytes();
    assert_eq!(
        oci.put_manifest(&name, "1.0", OCI_INDEX, &index)
            .await
            .status(),
        201
    );
    assert_eq!(
        oci.put_manifest(&name, "latest", OCI_INDEX, &index)
            .await
            .status(),
        201
    );
    let index_digest = sha(&index);
    let empty_cfg = b"{}";
    let sig = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": sha(empty_cfg), "size": 2},
        "layers": [],
        "subject": {"mediaType": OCI_INDEX, "digest": index_digest, "size": index.len()},
    })
    .to_string()
    .into_bytes();
    let sig_digest = sha(&sig);
    assert_eq!(
        oci.put_manifest(&name, &sig_digest, OCI_MANIFEST, &sig)
            .await
            .status(),
        201
    );

    // Refused: a repository of packages, an empty image name, an empty
    // reference (a script's unset variable: never the whole image, #545), a
    // misspelt reference key (`tag=`, `digest=`, `ref=`: never the whole
    // image, #595), a reference that is no digest; unknown tags and
    // manifests are 404.
    let nuget = repo_name("nu");
    create_repo(&srv, json!({"name": nuget, "kind": "hosted"})).await;
    let (u, p) = srv.admin_basic();
    let resp = srv
        .client()
        .delete(format!(
            "{}/admin/repositories/{nuget}/images",
            srv.base_url
        ))
        .basic_auth(u, Some(p))
        .query(&[image()])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    assert_eq!(delete(vec![]).await.status(), 400);
    assert_eq!(
        delete(vec![image(), ("reference", String::new())])
            .await
            .status(),
        400
    );
    assert_eq!(oci.head(&name, "manifests/1.0").await.status(), 200);
    for key in ["tag", "digest", "ref"] {
        assert_eq!(
            delete(vec![image(), (key, "1.0".into())]).await.status(),
            400,
            "{key}="
        );
    }
    assert_eq!(oci.head(&name, "manifests/1.0").await.status(), 200);
    assert_eq!(
        delete(vec![image(), ("reference", "sha256:nothex".into())])
            .await
            .status(),
        400
    );
    assert_eq!(
        delete(vec![image(), ("reference", "2.0".into())])
            .await
            .status(),
        404
    );
    assert_eq!(
        delete(vec![image(), ("reference", sha(b"none"))])
            .await
            .status(),
        404
    );
    assert_eq!(
        delete(vec![("image", "team/other".into())]).await.status(),
        404
    );

    // A tag goes alone: its manifest still pulls by digest.
    let resp = delete(vec![image(), ("reference", "arm64".into())]).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"manifests": 0, "tags": 1})
    );
    assert_eq!(oci.head(&name, "manifests/arm64").await.status(), 404);
    assert_eq!(
        oci.head(&name, &format!("manifests/{arm}")).await.status(),
        200
    );

    // The preview (the web UI's confirmation, #546) says what a delete
    // would remove, with the delete's refusals, and removes nothing: every
    // tag on the manifest, what goes along, and the indexes that list it.
    let preview = |query: Vec<(&'static str, String)>| {
        let (srv, path) = (&srv, &path);
        async move {
            let (u, p) = srv.admin_basic();
            srv.client()
                .get(format!("{}{path}/delete-preview", srv.base_url))
                .basic_auth(u, Some(p))
                .query(&query)
                .send()
                .await
                .unwrap()
        }
    };
    assert_eq!(preview(vec![]).await.status(), 400);
    assert_eq!(
        preview(vec![image(), ("tag", "1.0".into())]).await.status(),
        400
    );
    for missing in ["2.0".to_string(), sha(b"none")] {
        assert_eq!(
            preview(vec![image(), ("reference", missing)])
                .await
                .status(),
            404
        );
    }
    let resp = preview(vec![image(), ("reference", index_digest.clone())]).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({
            "manifests": 3, "listed": 1, "referrers": 1,
            "tags": ["1.0", "latest"], "tags_total": 2,
            "indexes": [], "indexes_total": 0,
        })
    );
    let resp = preview(vec![image(), ("reference", amd.clone())]).await;
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({
            "manifests": 1, "listed": 0, "referrers": 0,
            "tags": ["amd64"], "tags_total": 1,
            "indexes": [index_digest], "indexes_total": 1,
        })
    );
    let resp = preview(vec![image(), ("reference", "latest".into())]).await;
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({
            "manifests": 0, "listed": 0, "referrers": 0,
            "tags": ["latest"], "tags_total": 1,
            "indexes": [], "indexes_total": 0,
        })
    );
    let resp = preview(vec![image()]).await;
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({
            "manifests": 4, "listed": 0, "referrers": 0,
            "tags": ["1.0", "amd64", "latest"], "tags_total": 3,
            "indexes": [], "indexes_total": 0,
        })
    );
    assert_eq!(oci.head(&name, "manifests/latest").await.status(), 200);

    // The index goes with its tags, its signature and the platform manifest
    // only it listed; the one still tagged stays.
    let resp = delete(vec![image(), ("reference", index_digest.clone())]).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"manifests": 3, "tags": 2})
    );
    for gone in [&index_digest, &arm, &sig_digest] {
        assert_eq!(
            oci.head(&name, &format!("manifests/{gone}")).await.status(),
            404
        );
    }
    assert_eq!(oci.head(&name, "manifests/1.0").await.status(), 404);
    assert_eq!(oci.head(&name, "manifests/amd64").await.status(), 200);

    // A repository with images is not deleted; without, it is.
    let repo_path = format!("{}/admin/repositories/{repo}", srv.base_url);
    let (u, p) = srv.admin_basic();
    let resp = srv
        .client()
        .delete(&repo_path)
        .basic_auth(&u, Some(&p))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
    let resp = delete(vec![image()]).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"manifests": 1, "tags": 1})
    );
    assert_eq!(
        oci.head(&name, &format!("manifests/{amd}")).await.status(),
        404
    );
    assert_eq!(delete(vec![image()]).await.status(), 404);
    let resp = srv
        .client()
        .delete(&repo_path)
        .basic_auth(&u, Some(&p))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
}

/// Deleting an image of more manifests than one batch (#612): every
/// manifest and tag goes, a batch at a time, the newest first, so an index
/// goes before the manifests it lists; each manifest's own blob is released
/// once, and a blob another image's manifest still holds is kept.
#[tokio::test]
async fn admins_delete_an_image_of_many_manifests_in_batches() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/team/app");
    let other = format!("{repo}/team/other");
    let (cfg, layer) = (config("amd64"), b"shared layer".to_vec());
    for image in [&name, &other] {
        oci.push_blob(image, &cfg).await;
        oci.push_blob(image, &layer).await;
    }
    // More manifests than a batch takes (100), only the first few tagged.
    let auth = oci.bearer(&name, "pull,push").await;
    let mut digests = Vec::new();
    for i in 0..105 {
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {"mediaType": OCI_CONFIG, "digest": sha(&cfg), "size": cfg.len()},
            "layers": [{"mediaType": LAYER, "digest": sha(&layer), "size": layer.len()}],
            "annotations": {"build": i.to_string()},
        })
        .to_string()
        .into_bytes();
        let digest = sha(&manifest);
        let reference = if i < 3 {
            format!("v{i}")
        } else {
            digest.clone()
        };
        let resp = srv
            .client()
            .put(format!("{}/v2/{name}/manifests/{reference}", srv.base_url))
            .header(AUTHORIZATION, &auth)
            .header(CONTENT_TYPE, OCI_MANIFEST)
            .body(manifest.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
        if i == 0 {
            // The same manifest in another image holds the same blob.
            let resp = oci
                .put_manifest(&other, "v0", OCI_MANIFEST, &manifest)
                .await;
            assert_eq!(resp.status(), 201);
        }
        digests.push(digest);
    }
    let index = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [
            {"mediaType": OCI_MANIFEST, "digest": digests[0], "size": 1},
            {"mediaType": OCI_MANIFEST, "digest": digests[1], "size": 1},
        ]
    })
    .to_string()
    .into_bytes();
    assert_eq!(
        oci.put_manifest(&name, "multi", OCI_INDEX, &index)
            .await
            .status(),
        201
    );
    digests.push(sha(&index));

    // The newest manifest, the index, is the first to go.
    let ids = forge_db::oci_dao::image_manifest_ids(&srv.pool, repo_id, "team/app")
        .await
        .unwrap();
    let index_id: i64 = sqlx::query_scalar(
        "SELECT id FROM oci_manifest WHERE repository_id = $1 AND image = 'team/app' AND digest = $2",
    )
    .bind(repo_id)
    .bind(sha(&index))
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert_eq!((ids.len(), ids[0]), (106, index_id));

    let (u, p) = srv.admin_basic();
    let resp = srv
        .client()
        .delete(format!("{}/admin/repositories/{repo}/images", srv.base_url))
        .basic_auth(&u, Some(&p))
        .query(&[("image", "team/app")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"manifests": 106, "tags": 4})
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oci_manifest WHERE repository_id = $1 AND image = 'team/app'",
    )
    .bind(repo_id)
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    for tag in ["v0", "v2", "multi"] {
        assert_eq!(
            oci.head(&name, &format!("manifests/{tag}")).await.status(),
            404
        );
    }

    // Each manifest's blob is released once: those of this image alone are
    // queued for deletion, the one the other image holds stays.
    let blobs: Vec<String> = digests
        .iter()
        .map(|d| d.trim_start_matches("sha256:").to_string())
        .collect();
    let counts: Vec<(String, i64)> =
        sqlx::query_as("SELECT sha256, ref_count FROM blob WHERE sha256 = ANY($1)")
            .bind(&blobs)
            .fetch_all(&srv.pool)
            .await
            .unwrap();
    assert_eq!(counts.len(), blobs.len());
    for (sha256, ref_count) in &counts {
        let expected = i64::from(*sha256 == blobs[0]);
        assert_eq!(*ref_count, expected, "{sha256}");
    }
    let queued: Vec<String> =
        sqlx::query_scalar("SELECT sha256 FROM blob_outbox WHERE sha256 = ANY($1)")
            .bind(&blobs)
            .fetch_all(&srv.pool)
            .await
            .unwrap();
    assert_eq!(queued.len(), blobs.len() - 1);
    assert!(!queued.contains(&blobs[0]));
    assert_eq!(oci.head(&other, "manifests/v0").await.status(), 200);
}

/// Collects what a `fmt` subscriber writes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// The lines written that contain `what`.
    fn lines(&self, what: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains(what))
            .map(str::to_string)
            .collect()
    }
}

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Deleting a whole image commits batch after batch. Cut off by the request
/// timeout, it leaves the batches committed by then, and the audit log says
/// who deleted them: the delete is in it from before the first batch (#771).
#[tokio::test]
async fn an_image_delete_cut_off_by_the_request_timeout_is_audited() {
    let srv = common::start_with(
        common::pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            server_extra: Some("request_timeout_seconds = 4\n".into()),
            ..Default::default()
        },
    )
    .await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let layer = format!("audited {}", unique()).into_bytes();
    let first = oci
        .push_image(&format!("{repo}/app"), "v1", "amd64", &layer)
        .await;
    // Newer ones, which go first: a batch of 100, then 20 and the one pushed.
    let more = 120;
    seed_manifests(
        &srv,
        (repo_id, "app"),
        repo_id,
        "app",
        1..1 + more,
        "2026-01-01T00:00:00Z",
        None,
    )
    .await;
    sqlx::query("UPDATE blob SET ref_count = ref_count + $1 WHERE sha256 = $2")
        .bind(more)
        .bind(first.trim_start_matches("sha256:"))
        .execute(&srv.pool)
        .await
        .unwrap();
    let left = async || -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM oci_manifest WHERE repository_id = $1 AND image = 'app'",
        )
        .bind(repo_id)
        .fetch_one(&srv.pool)
        .await
        .unwrap()
    };
    let (u, p) = srv.admin_basic();
    let delete = async |image: &str| {
        srv.client()
            .delete(format!("{}/admin/repositories/{repo}/images", srv.base_url))
            .basic_auth(&u, Some(&p))
            .query(&[("image", image)])
            .send()
            .await
            .unwrap()
    };

    // The server runs on this test's thread, and logs to its subscriber.
    // `tracing` asks once whether a log line is wanted, and as long as there
    // is one subscriber alone, it asks that of the thread that gets to the
    // line first: another test's, which has none. With two it asks both.
    let _another = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(captured.clone())
            .with_ansi(false)
            .with_env_filter("off,forge::audit=info")
            .finish(),
    );
    let audited = |what: &str| -> Vec<String> {
        captured
            .lines(what)
            .into_iter()
            .filter(|line| line.contains(&repo))
            .collect()
    };

    // The second batch waits for the manifest pushed first until the
    // request times out.
    let mut blocker = srv.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM oci_manifest WHERE id = $1 FOR UPDATE")
        .bind(manifest_id(&srv, repo_id, "app", &first).await)
        .execute(&mut *blocker)
        .await
        .unwrap();
    assert_eq!(delete("app").await.status(), 408);
    assert_eq!(left().await, 21, "the first batch stays deleted");
    let started = audited("image delete started");
    assert_eq!(started.len(), 1, "{started:?}");
    for field in ["image=app", "manifests=121", "principal="] {
        assert!(started[0].contains(field), "{field} in {started:?}");
    }
    assert!(audited("image delete repo=").is_empty(), "it did not end");
    blocker.rollback().await.unwrap();

    // Run again, it ends, and says so.
    let resp = delete("app").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"manifests": 21, "tags": 1})
    );
    assert_eq!(audited("image delete started").len(), 2);
    let ended = audited("image delete repo=");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert!(ended[0].contains("status=200"), "{ended:?}");

    // Nothing to delete: nothing started.
    assert_eq!(delete("app").await.status(), 404);
    assert_eq!(audited("image delete started").len(), 2);
}

/// The statement that takes an image's lock (`oci_dao::lock_image`), as
/// `common::wait_for_lock_wait` matches it.
const IMAGE_LOCK: &str = "%pg_advisory_xact_lock%forge.oci_image.%";

/// An index listing the manifests `children` as platform manifests.
fn index_of(children: &[&str], note: &str) -> Vec<u8> {
    json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": children
            .iter()
            .map(|digest| json!({"mediaType": OCI_MANIFEST, "digest": digest, "size": 1}))
            .collect::<Vec<_>>(),
        "annotations": {"note": note},
    })
    .to_string()
    .into_bytes()
}

async fn manifest_id(srv: &TestServer, repo_id: i64, image: &str, digest: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT id FROM oci_manifest WHERE repository_id = $1 AND image = $2 AND digest = $3",
    )
    .bind(repo_id)
    .bind(image)
    .bind(digest)
    .fetch_one(&srv.pool)
    .await
    .unwrap()
}

/// An administrator deletes `v1`'s index while CI pushes `v2`, an index
/// listing the same platform manifest (#560). The push holds the platform
/// manifest `FOR SHARE` and commits its index while the delete waits for
/// that manifest's lock; the delete's locking statement, whose snapshot
/// predates the push, never returns the new index. The delete used to decide
/// on that statement's rows and deleted the platform manifest `v2` lists; it
/// reads the image again under the locks and keeps it. Since #575 the delete
/// waits for the push earlier, at the image's lock, and reads the image only
/// once the push committed.
#[tokio::test]
async fn an_admin_delete_keeps_a_platform_manifest_an_index_pushed_meanwhile_lists() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    let layer = format!("shared platform {}", unique()).into_bytes();
    // The platform manifest, kept by the indexes alone, and v1's index.
    let child = oci.push_image(&name, "amd64", "amd64", &layer).await;
    assert_eq!(oci.delete(&name, "manifests/amd64").await.status(), 202);
    let old_index = index_of(&[&child], "v1");
    assert_eq!(
        oci.put_manifest(&name, "v1", OCI_INDEX, &old_index)
            .await
            .status(),
        201
    );
    let child_id = manifest_id(&srv, repo_id, "app", &child).await;

    // The push of v2 stops where it creates its tag, behind another
    // transaction's uncommitted `v2`: by then it holds the platform manifest
    // FOR SHARE and has inserted its index.
    let mut blocker = srv.pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO oci_tag (repository_id, image, tag, manifest_id) VALUES ($1, 'app', 'v2', $2)",
    )
    .bind(repo_id)
    .bind(child_id)
    .execute(&mut *blocker)
    .await
    .unwrap();
    let new_index = index_of(&[&child], "v2");
    let push = tokio::spawn({
        let request = srv
            .client()
            .put(format!("{}/v2/{name}/manifests/v2", srv.base_url))
            .header(AUTHORIZATION, oci.bearer(&name, "pull,push").await)
            .header(CONTENT_TYPE, OCI_INDEX)
            .body(new_index.clone());
        async move { request.send().await.unwrap().status() }
    });
    common::wait_for_lock_wait(&srv.pool, &["%INSERT INTO oci_tag%ON CONFLICT%"]).await;

    // The delete of v1's index waits for the push, which holds the image's
    // lock.
    let (u, p) = srv.admin_basic();
    let delete = tokio::spawn({
        let request = srv
            .client()
            .delete(format!("{}/admin/repositories/{repo}/images", srv.base_url))
            .basic_auth(u, Some(p))
            .query(&[("image", "app".to_string()), ("reference", sha(&old_index))]);
        async move { request.send().await.unwrap() }
    });
    common::wait_for_lock_wait(&srv.pool, &[IMAGE_LOCK]).await;

    // The push commits its index and its tag; only then is the delete
    // granted the lock.
    blocker.rollback().await.unwrap();
    assert_eq!(push.await.unwrap(), 201);
    let resp = delete.await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"manifests": 1, "tags": 1})
    );

    assert_eq!(oci.head(&name, "manifests/v1").await.status(), 404);
    assert_eq!(
        oci.head(&name, &format!("manifests/{}", sha(&old_index)))
            .await
            .status(),
        404
    );
    // v2 pulls whole: its index, and the platform manifest it lists.
    assert_eq!(oci.head(&name, "manifests/v2").await.status(), 200);
    assert_eq!(
        oci.get(&name, &format!("manifests/{child}")).await.status(),
        200,
        "the platform manifest v2 lists"
    );
}

/// A delete locks the manifests in id order, a push the manifests its index
/// lists in digest order: the two can wait for each other, and Postgres
/// aborts one of them (`40P01`). The delete, of a manifest or of the whole
/// image, then runs once more instead of answering 500 (#560).
#[tokio::test]
async fn an_admin_delete_that_deadlocks_with_a_push_runs_again() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    for (image, whole) in [("one", false), ("all", true)] {
        let name = format!("{repo}/{image}");
        let layer = format!("deadlock {image} {}", unique()).into_bytes();
        let first = oci.push_image(&name, "amd64", "amd64", &layer).await;
        let second = oci.push_image(&name, "arm64", "arm64", &layer).await;
        for tag in ["amd64", "arm64"] {
            let resp = oci.delete(&name, &format!("manifests/{tag}")).await;
            assert_eq!(resp.status(), 202);
        }
        let index = index_of(&[&first, &second], "v1");
        assert_eq!(
            oci.put_manifest(&name, "v1", OCI_INDEX, &index)
                .await
                .status(),
            201
        );
        let first_id = manifest_id(&srv, repo_id, image, &first).await;
        let second_id = manifest_id(&srv, repo_id, image, &second).await;
        assert!(first_id < second_id);

        // A push of an index: it holds the manifest the delete locks last...
        let mut push = srv.pool.begin().await.unwrap();
        let share = "SELECT id FROM oci_manifest WHERE id = $1 FOR SHARE";
        sqlx::query(share)
            .bind(second_id)
            .execute(&mut *push)
            .await
            .unwrap();
        // ...while the delete starts, locks the other and waits.
        let (u, p) = srv.admin_basic();
        let delete = tokio::spawn({
            let mut query = vec![("image", image.to_string())];
            if !whole {
                query.push(("reference", sha(&index)));
            }
            let request = srv
                .client()
                .delete(format!("{}/admin/repositories/{repo}/images", srv.base_url))
                .basic_auth(u, Some(p))
                .query(&query);
            async move { request.send().await.unwrap() }
        });
        common::wait_for_lock_wait(
            &srv.pool,
            &[
                "%FROM oci_manifest m%FOR UPDATE OF m%",
                "%FROM oci_manifest WHERE id = ANY%FOR UPDATE%",
            ],
        )
        .await;
        // The push asks for the manifest the delete holds: a cycle. The
        // delete waited first, so its deadlock check (after 1 s) runs first
        // and aborts it, and the push is granted the lock.
        sqlx::query(share)
            .bind(first_id)
            .execute(&mut *push)
            .await
            .expect("the delete is the transaction Postgres aborts");
        // The delete runs again and waits for the push, which commits.
        common::wait_for_lock_wait(
            &srv.pool,
            &[
                "%FROM oci_manifest m%FOR UPDATE OF m%",
                "%FROM oci_manifest WHERE id = ANY%FOR UPDATE%",
            ],
        )
        .await;
        push.commit().await.unwrap();

        let resp = delete.await.unwrap();
        assert_eq!(resp.status(), 200, "{image}");
        assert_eq!(
            resp.json::<Value>().await.unwrap(),
            json!({"manifests": 3, "tags": 1}),
            "{image}"
        );
        assert_eq!(oci.head(&name, "manifests/v1").await.status(), 404);
    }
}

/// An administrator deletes a manifest of an image while a tag of the image
/// is written: CI pushes `latest` again, or the tag is deleted, from the
/// admin API or by a registry client (#575). The delete locked the image's
/// manifests and then its tags; the tag's writer locked the tag and then the
/// manifest it points at, or the one it leaves. Each then waited for a row
/// the other held, Postgres aborted the writer, and it answered 500. Both now
/// take the image's lock first, so the writer waits for the delete to commit.
#[tokio::test]
async fn an_image_delete_and_a_tag_write_wait_for_each_other_instead_of_deadlocking() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let (u, p) = srv.admin_basic();
    let images_url = format!("{}/admin/repositories/{repo}/images", srv.base_url);
    for writer in ["push", "admin-tag-delete", "registry-tag-delete"] {
        let name = format!("{repo}/{writer}");
        let layer = format!("lock order {writer} {}", unique()).into_bytes();
        // What `latest` points at, what the push moves it to, and the
        // manifest the administrator deletes, the first in tag order.
        oci.push_image(&name, "latest", "amd64", &layer).await;
        let next = image(&config("arm64"), &[&layer]);
        oci.push_image(&name, "next", "arm64", &layer).await;
        let doomed = oci.push_image(&name, "aaa", "s390x", &layer).await;

        // The delete holds the image's lock and its manifests, and stops at
        // its first tag, which another transaction holds.
        let mut blocker = srv.pool.begin().await.unwrap();
        sqlx::query(
            "SELECT 1 FROM oci_tag WHERE repository_id = $1 AND image = $2 AND tag = 'aaa' \
             FOR UPDATE",
        )
        .bind(repo_id)
        .bind(writer)
        .execute(&mut *blocker)
        .await
        .unwrap();
        let delete = tokio::spawn({
            let request = srv
                .client()
                .delete(&images_url)
                .basic_auth(&u, Some(&p))
                .query(&[("image", writer), ("reference", doomed.as_str())]);
            async move { request.send().await.unwrap() }
        });
        common::wait_for_lock_wait(&srv.pool, &["%FROM oci_tag t%FOR UPDATE OF t%"]).await;

        // The writer of `latest` starts meanwhile and waits for the delete.
        let request = match writer {
            "push" => srv
                .client()
                .put(format!("{}/v2/{name}/manifests/latest", srv.base_url))
                .header(AUTHORIZATION, oci.bearer(&name, "pull,push").await)
                .header(CONTENT_TYPE, OCI_MANIFEST)
                .body(next.clone()),
            "admin-tag-delete" => srv
                .client()
                .delete(&images_url)
                .basic_auth(&u, Some(&p))
                .query(&[("image", writer), ("reference", "latest")]),
            _ => srv
                .client()
                .delete(format!("{}/v2/{name}/manifests/latest", srv.base_url))
                .header(AUTHORIZATION, oci.bearer(&name, "delete").await),
        };
        let write = tokio::spawn(async move { request.send().await.unwrap().status() });
        common::wait_for_lock_wait(&srv.pool, &[IMAGE_LOCK]).await;

        // The delete goes on to the tags; neither is aborted.
        blocker.rollback().await.unwrap();
        let resp = delete.await.unwrap();
        assert_eq!(resp.status(), 200, "{writer}");
        assert_eq!(
            resp.json::<Value>().await.unwrap(),
            json!({"manifests": 1, "tags": 1}),
            "{writer}"
        );
        let (written, latest) = match writer {
            "push" => (201, 200),
            "admin-tag-delete" => (200, 404),
            _ => (202, 404),
        };
        assert_eq!(write.await.unwrap(), written, "{writer}");
        let resp = oci.head(&name, "manifests/latest").await;
        assert_eq!(resp.status(), latest, "{writer}");
        if writer == "push" {
            assert_eq!(
                resp.headers()["docker-content-digest"].to_str().unwrap(),
                sha(&next)
            );
        }
        assert_eq!(oci.head(&name, "manifests/aaa").await.status(), 404);
        assert_eq!(oci.head(&name, "manifests/next").await.status(), 200);
    }
}

const HELM_CONFIG: &str = "application/vnd.cncf.helm.config.v1+json";
const HELM_CHART: &str = "application/vnd.cncf.helm.chart.content.v1.tar+gzip";

/// A gzipped ustar archive of `(path, contents)` entries.
fn tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write as _;
    let mut tar = Vec::new();
    for (path, data) in entries {
        let mut h = [0u8; 512];
        h[..path.len()].copy_from_slice(path.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&h);
        tar.extend_from_slice(data);
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.extend_from_slice(&[0u8; 1024]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap()
}

/// A Helm chart as `helm push` stores it: its config blob, chart archive
/// and manifest.
fn helm_chart(name: &str, version: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let config = json!({
        "apiVersion": "v2", "name": name, "version": version, "appVersion": "2.0",
        "description": format!("The {name} chart"), "type": "application",
    })
    .to_string()
    .into_bytes();
    let chart_yaml =
        format!("apiVersion: v2\nname: {name}\nversion: {version}\nappVersion: \"2.0\"\n");
    let archive = tgz(&[
        (&format!("{name}/Chart.yaml"), chart_yaml.as_bytes()),
        (&format!("{name}/values.yaml"), b"replicas: 1\n"),
        (
            &format!("{name}/README.md"),
            format!("# {name}\n").as_bytes(),
        ),
        (&format!("{name}/charts/sub/README.md"), b"# a subchart\n"),
    ]);
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": HELM_CONFIG, "digest": sha(&config), "size": config.len()},
        "layers": [{"mediaType": HELM_CHART, "digest": sha(&archive), "size": archive.len()}],
        "annotations": {"org.opencontainers.image.title": name, "org.opencontainers.image.version": version},
    })
    .to_string()
    .into_bytes();
    (config, archive, manifest)
}

/// Seed enough image metadata to cross the former per-member browse limit,
/// without making thousands of registry uploads.
async fn populated_image_repo(srv: &TestServer) -> String {
    let repo = repo_name("image-pages");
    let row = create_repo(
        srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = row["id"].as_i64().unwrap();
    admin_oci(srv)
        .await
        .push_image(
            &format!("{repo}/team/app-00000"),
            "latest",
            "amd64",
            b"layer",
        )
        .await;
    sqlx::query(
        r#"
        INSERT INTO oci_manifest
            (repository_id, image, digest, blob_sha256, media_type, size, summary)
        SELECT repository_id, 'team/app-' || lpad(n::text, 5, '0'),
               digest, blob_sha256, media_type, size, summary
        FROM oci_manifest CROSS JOIN generate_series(1, 5002) AS n
        WHERE repository_id = $1 AND image = 'team/app-00000'
        "#,
    )
    .bind(repo_id)
    .execute(&srv.pool)
    .await
    .unwrap();
    repo
}

async fn browse_image_page(
    srv: &TestServer,
    session: &common::BrowserSession,
    query: &str,
) -> Value {
    let resp = session
        .apply(
            srv.client()
                .get(format!("{}/browse/images?{query}", srv.base_url)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    resp.json().await.unwrap()
}

#[tokio::test]
async fn browse_images_pages_past_5000_and_searches_case_insensitively() {
    let srv = common::start().await;
    let repo = populated_image_repo(&srv).await;
    let other = repo_name("other");
    let group = repo_name("image-group");
    create_repo(
        &srv,
        json!({"name": other, "kind": "hosted", "format": "docker"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker"}),
    )
    .await;
    for (member, priority) in [(&repo, 20), (&other, 10)] {
        assert_eq!(
            admin_post(
                &srv,
                &format!("/admin/repositories/{group}/members"),
                json!({"member": member, "priority": priority}),
            )
            .await
            .status(),
            201
        );
    }
    let oci = admin_oci(&srv).await;
    for image in ["team/app-05001", "team/other"] {
        oci.push_image(&format!("{other}/{image}"), "latest", "amd64", b"other")
            .await;
    }
    let session = srv
        .login(srv.admin_user.as_deref().unwrap(), "adminpw")
        .await;
    for (name, total) in [(&repo, 5003), (&group, 5004)] {
        for (skip, expected) in [
            (0, json!(["team/app-00000", "team/app-00001"])),
            (5000, json!(["team/app-05000", "team/app-05001"])),
            (6000, json!([])),
        ] {
            let page =
                browse_image_page(&srv, &session, &format!("repo={name}&skip={skip}&take=2")).await;
            assert_eq!(page["total"], total);
            let names: Vec<_> = page["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["image"].clone())
                .collect();
            assert_eq!(json!(names), expected);
            if skip == 5000 {
                assert_eq!(page["items"][1]["tag_count"], 0, "first member wins");
            }
        }
        let page =
            browse_image_page(&srv, &session, &format!("repo={name}&skip=5002&take=2")).await;
        assert_eq!(page["items"][0]["image"], "team/app-05002");
        assert_eq!(page["items"].as_array().unwrap().len(), total - 5002);
        for q in ["team/app-0500", "Team/App-0500", "TEAM/APP-0500"] {
            let page =
                browse_image_page(&srv, &session, &format!("repo={name}&q={q}&take=2")).await;
            assert_eq!(page["total"], 3);
            assert_eq!(page["items"][0]["image"], "team/app-05000");
            assert_eq!(page["items"][1]["image"], "team/app-05001");
        }
        let page = browse_image_page(&srv, &session, &format!("repo={name}&q=missing")).await;
        assert_eq!(page["total"], 0);
        assert_eq!(page["items"], json!([]));
    }
}

#[tokio::test]
async fn browse_images_selector_counts_and_pages_after_filtering() {
    let srv = common::start().await;
    let repo = populated_image_repo(&srv).await;
    let (username, _, user_id) = user_with_token(&srv).await;
    let selector: Value = admin_post(
        &srv,
        "/admin/content-selectors",
        json!({"name": repo_name("late-images"), "includes": ["team/app-0500*"]}),
    )
    .await
    .json()
    .await
    .unwrap();
    let role: Value = admin_post(
        &srv,
        "/admin/roles",
        json!({"name": repo_name("image-reader")}),
    )
    .await
    .json()
    .await
    .unwrap();
    let role_id = role["id"].as_i64().unwrap();
    assert_eq!(
        admin_put(
            &srv,
            &format!("/admin/roles/{role_id}/grants"),
            json!({"repository": repo, "level": "read", "selector_id": selector["id"]}),
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        admin_put(
            &srv,
            &format!("/admin/users/{user_id}/roles"),
            json!({"role_id": role_id}),
        )
        .await
        .status(),
        204
    );
    let session = srv.login(&username, "pw-pw-pw-pw-pw").await;
    for (skip, expected) in [
        (0, json!(["team/app-05000", "team/app-05001"])),
        (2, json!(["team/app-05002"])),
        (3, json!([])),
    ] {
        let page =
            browse_image_page(&srv, &session, &format!("repo={repo}&skip={skip}&take=2")).await;
        assert_eq!(page["total"], 3);
        let names: Vec<_> = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["image"].clone())
            .collect();
        assert_eq!(json!(names), expected);
    }
}

/// Copy the manifest of image `template` of repository `from` into
/// repository `to` as the images `team/app-<n>` for `range`, without
/// registry uploads.
async fn seed_images(
    srv: &TestServer,
    from: i64,
    template: &str,
    to: i64,
    range: std::ops::Range<i64>,
) {
    sqlx::query(
        r#"
        INSERT INTO oci_manifest
            (repository_id, image, digest, blob_sha256, media_type, size, summary)
        SELECT $3, 'team/app-' || lpad(n::text, 5, '0'),
               digest, blob_sha256, media_type, size, summary
        FROM oci_manifest CROSS JOIN generate_series($4::bigint, $5::bigint - 1) AS n
        WHERE repository_id = $1 AND image = $2
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(from)
    .bind(template)
    .bind(to)
    .bind(range.start)
    .bind(range.end)
    .execute(&srv.pool)
    .await
    .unwrap();
}

/// A group's image list over a large proxy (#596): it reads each member's
/// images a batch at a time by name (what that costs is
/// `forge-db`'s `oci_images` test), lists them all, searches them, and
/// still keeps an image the hosted member owns off the proxy's list for a
/// caller who may not read that member, asking only of the proxy's images
/// whether the owner holds them.
#[tokio::test]
async fn a_group_lists_a_large_proxys_images_in_batches() {
    let srv = common::start().await;
    let (hosted, proxy, group) = (repo_name("own"), repo_name("big"), repo_name("grp"));
    let hosted_id = create_repo(
        &srv,
        json!({"name": hosted, "kind": "hosted", "format": "docker"}),
    )
    .await["id"]
        .as_i64()
        .unwrap();
    let proxy_id = create_repo(
        &srv,
        json!({"name": proxy, "kind": "proxy", "format": "docker", "remote_url": "http://127.0.0.1:9"}),
    )
    .await["id"]
        .as_i64()
        .unwrap();
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker"}),
    )
    .await;
    for (member, priority) in [(&hosted, 10), (&proxy, 5)] {
        let resp = admin_post(
            &srv,
            &format!("/admin/repositories/{group}/members"),
            json!({"member": member, "priority": priority}),
        )
        .await;
        assert_eq!(resp.status(), 201);
    }
    admin_oci(&srv)
        .await
        .push_image(&format!("{hosted}/team/app-02500"), "1", "amd64", b"owned")
        .await;
    // More than a batch of images, the owned one among them.
    seed_images(&srv, hosted_id, "team/app-02500", proxy_id, 0..4_500).await;
    let (user, token, uid) = user_with_token(&srv).await;
    grant(&srv, uid, &group, "read").await;
    grant(&srv, uid, &proxy, "read").await;

    let list = |query: String| {
        let (srv, user, token, group) = (&srv, &user, &token, &group);
        async move {
            let resp = srv
                .client()
                .get(format!(
                    "{}/browse/images?repo={group}&{query}",
                    srv.base_url
                ))
                .basic_auth(user, Some(token))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let body: Value = resp.json().await.unwrap();
            let images: Vec<String> = body["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["image"].as_str().unwrap().to_string())
                .collect();
            (body["total"].clone(), images)
        }
    };
    let (total, images) = list("take=2".into()).await;
    assert_eq!(total, 4_499, "all but the owned image");
    assert_eq!(images, ["team/app-00000", "team/app-00001"]);
    let (total, images) = list("skip=2497&take=4".into()).await;
    assert_eq!(total, 4_499);
    assert_eq!(
        images,
        [
            "team/app-02497",
            "team/app-02498",
            "team/app-02499",
            "team/app-02501"
        ]
    );
    let (total, images) = list("q=app-0449&take=20".into()).await;
    assert_eq!(total, 10);
    assert_eq!(images.last().unwrap(), "team/app-04499");
    let (total, _) = list("q=app-0250&take=20".into()).await;
    assert_eq!(total, 9, "the owned image stays off the search too");

    // Who reads the owner lists its image, from the owner.
    grant(&srv, uid, &hosted, "read").await;
    let (total, images) = list("q=app-02500".into()).await;
    assert_eq!(
        (total, images),
        (json!(1), vec!["team/app-02500".to_string()])
    );
}

/// Helm charts pushed as artifacts: the image page lists them by their
/// config type, and `/browse/chart` reads their metadata, README and values
/// from the blobs Forge holds, through a group too.
/// The digest of the seeded manifest `n` ([`seed_manifests`]).
fn seeded_digest(n: i64) -> String {
    format!("sha256:{n:064x}")
}

/// Manifests `range` of `image` in repository `repo_id`, as pushes left
/// them: manifest `n` has the digest [`seeded_digest`], was pushed `n`
/// minutes after `pushed_from`, is `n + 1` bytes of layers for linux/amd64
/// and, with `tag_prefix`, is tagged `<tag_prefix><n, five digits>`. They
/// share the blob of the image `template` of repository `template_repo`.
async fn seed_manifests(
    srv: &TestServer,
    (template_repo, template): (i64, &str),
    repo_id: i64,
    image: &str,
    range: std::ops::Range<i64>,
    pushed_from: &str,
    tag_prefix: Option<&str>,
) {
    sqlx::query(
        r#"
        INSERT INTO oci_manifest
            (repository_id, image, digest, blob_sha256, media_type, size, summary,
             created_at, untagged_since)
        SELECT $3, $4, 'sha256:' || lpad(to_hex(n), 64, '0'), t.blob_sha256,
               'application/vnd.oci.image.manifest.v1+json', 100,
               jsonb_build_object('layers_size', n + 1, 'platform', 'linux/amd64'),
               $7::timestamptz + n * interval '1 minute',
               CASE WHEN $8::text IS NULL THEN now() END
        FROM (SELECT blob_sha256 FROM oci_manifest
              WHERE repository_id = $1 AND image = $2 LIMIT 1) t,
             generate_series($5::bigint, $6::bigint - 1) AS n
        "#,
    )
    .bind(template_repo)
    .bind(template)
    .bind(repo_id)
    .bind(image)
    .bind(range.start)
    .bind(range.end)
    .bind(pushed_from)
    .bind(tag_prefix)
    .execute(&srv.pool)
    .await
    .unwrap();
    let Some(prefix) = tag_prefix else {
        return;
    };
    sqlx::query(
        r#"
        INSERT INTO oci_tag (repository_id, image, tag, manifest_id)
        SELECT m.repository_id, m.image, $5 || lpad(n::text, 5, '0'), m.id
        FROM generate_series($3::bigint, $4::bigint - 1) AS n
        JOIN oci_manifest m ON m.repository_id = $1 AND m.image = $2
                           AND m.digest = 'sha256:' || lpad(to_hex(n), 64, '0')
        "#,
    )
    .bind(repo_id)
    .bind(image)
    .bind(range.start)
    .bind(range.end)
    .bind(prefix)
    .execute(&srv.pool)
    .await
    .unwrap();
}

/// Point `tag` of `image` at its seeded manifest `n`, as a push does.
async fn seed_tag(srv: &TestServer, repo_id: i64, image: &str, tag: &str, n: i64) {
    sqlx::query(
        r#"
        WITH tagged AS (
            UPDATE oci_manifest SET untagged_since = NULL
            WHERE repository_id = $1 AND image = $2 AND digest = $4
            RETURNING id
        )
        INSERT INTO oci_tag (repository_id, image, tag, manifest_id)
        SELECT $1, $2, $3, id FROM tagged
        "#,
    )
    .bind(repo_id)
    .bind(image)
    .bind(tag)
    .bind(seeded_digest(n))
    .execute(&srv.pool)
    .await
    .unwrap();
}

/// The image page of `repo`'s `image`, as an administrator's browser asks.
async fn image_page(srv: &TestServer, repo: &str, image: &str) -> Value {
    let session = srv
        .login(srv.admin_user.as_deref().unwrap(), "adminpw")
        .await;
    let resp = session
        .apply(
            srv.client()
                .get(format!("{}/browse/images/{repo}/{image}", srv.base_url)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    resp.json().await.unwrap()
}

/// The strings of `items[..][key]`, in the page's order.
fn strings(items: &Value, key: &str) -> Vec<String> {
    items
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item[key].as_str().unwrap().to_string())
        .collect()
}

/// An image past the page's bounds (#561): the page lists its newest 1,000
/// tags by name with their manifests, newest first, counts all of both, and
/// still sizes an index by children the listing has no room for. An image
/// with few tags lists their manifests and fills up with its newest others.
#[tokio::test]
async fn the_image_page_lists_the_newest_of_an_image_past_its_bounds() {
    let srv = common::start().await;
    let repo = repo_name("big");
    let repo_id = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await["id"]
        .as_i64()
        .unwrap();
    // A pushed image, the newest of all: its blob is the seeded manifests'.
    let pushed = admin_oci(&srv)
        .await
        .push_image(&format!("{repo}/app"), "seed", "amd64", b"layer")
        .await;
    let template = (repo_id, "app");
    // 2,500 tagged manifests, then 1,500 older ones without a tag.
    seed_manifests(
        &srv,
        template,
        repo_id,
        "app",
        0..2_500,
        "2025-01-01",
        Some("t-"),
    )
    .await;
    seed_manifests(
        &srv,
        template,
        repo_id,
        "app",
        2_500..4_000,
        "2024-01-01",
        None,
    )
    .await;
    // An index among the newest, of two of the old manifests and one the
    // repository does not hold.
    sqlx::query(
        r#"
        WITH index AS (
            UPDATE oci_manifest
            SET media_type = 'application/vnd.oci.image.index.v1+json', summary = '{}'
            WHERE repository_id = $1 AND image = 'app' AND digest = $2
            RETURNING id
        )
        INSERT INTO oci_manifest_ref (manifest_id, kind, digest)
        SELECT id, 'manifest', unnest($3::text[]) FROM index
        "#,
    )
    .bind(repo_id)
    .bind(seeded_digest(2_400))
    .bind([
        seeded_digest(2_500),
        seeded_digest(2_501),
        seeded_digest(9_999),
    ])
    .execute(&srv.pool)
    .await
    .unwrap();

    let page = image_page(&srv, &repo, "app").await;
    assert_eq!(page["tags_total"], 2_501);
    assert_eq!(page["manifests_total"], 4_001);
    // The newest 1,000 tags: the pushed one and t-01501 … t-02499, by name.
    let mut expected: Vec<String> = (1_501..2_500).map(|n| format!("t-{n:05}")).collect();
    expected.insert(0, "seed".to_string());
    assert_eq!(strings(&page["tags"], "tag"), expected);
    // Their manifests and no other (the bound is reached), newest first,
    // each badged with its tag.
    let mut digests = vec![pushed.clone()];
    digests.extend((1_501..2_500).rev().map(seeded_digest));
    assert_eq!(strings(&page["manifests"], "digest"), digests);
    for tag in page["tags"].as_array().unwrap() {
        let manifest = page["manifests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["digest"] == tag["digest"])
            .unwrap_or_else(|| panic!("{tag}: its manifest is listed"));
        assert_eq!(manifest["tags"], json!([tag["tag"]]));
    }
    assert_eq!(page["tags"][0]["digest"], pushed.as_str());
    assert_eq!(page["tags"][1]["digest"], seeded_digest(1_501).as_str());
    // The index: as large as its two children Forge holds, on their
    // platform, though the page lists neither.
    let index = &page["manifests"][100];
    assert_eq!(index["digest"], seeded_digest(2_400).as_str());
    assert_eq!(index["children"].as_array().unwrap().len(), 3);
    assert_eq!(index["size"], 2_501 + 2_502);
    assert_eq!(index["platforms"], json!(["linux/amd64"]));
    let tag = &page["tags"][900];
    assert_eq!(tag["tag"], "t-02400");
    assert_eq!(tag["size"], 2_501 + 2_502);
    assert_eq!(tag["platforms"], json!(["linux/amd64"]));

    // Three old tags and 1,500 newer manifests without one: the tags'
    // manifests, then the newest others up to the bound.
    seed_manifests(&srv, template, repo_id, "ci", 0..1_500, "2025-01-01", None).await;
    for n in 0..3 {
        seed_tag(&srv, repo_id, "ci", &format!("v{n}"), n).await;
    }
    let page = image_page(&srv, &repo, "ci").await;
    assert_eq!(page["tags_total"], 3);
    assert_eq!(page["manifests_total"], 1_500);
    assert_eq!(strings(&page["tags"], "tag"), ["v0", "v1", "v2"]);
    let mut digests: Vec<String> = (503..1_500).rev().map(seeded_digest).collect();
    digests.extend((0..3).rev().map(seeded_digest));
    assert_eq!(strings(&page["manifests"], "digest"), digests);
    assert_eq!(page["manifests"][999]["tags"], json!(["v0"]));
}

/// A group's image page past the bounds (#561) reads the newest of each
/// member serving the image and lists what a pull through the group gets:
/// a tag two members have is the higher priority member's, a digest two
/// members hold is listed once as that member's, and both are counted once.
#[tokio::test]
async fn a_groups_image_page_lists_the_newest_of_its_members_past_the_bounds() {
    let srv = common::start().await;
    let (high, low, group) = (repo_name("high"), repo_name("low"), repo_name("grp"));
    let mut ids = Vec::new();
    for member in [&high, &low] {
        let row = create_repo(
            &srv,
            json!({"name": member, "kind": "hosted", "format": "docker"}),
        )
        .await;
        ids.push(row["id"].as_i64().unwrap());
    }
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker"}),
    )
    .await;
    for (member, priority) in [(&high, 10), (&low, 5)] {
        let resp = admin_post(
            &srv,
            &format!("/admin/repositories/{group}/members"),
            json!({"member": member, "priority": priority}),
        )
        .await;
        assert_eq!(resp.status(), 201);
    }
    let (high_id, low_id) = (ids[0], ids[1]);
    admin_oci(&srv)
        .await
        .push_image(&format!("{high}/seed"), "1", "amd64", b"layer")
        .await;
    let template = (high_id, "seed");
    // The higher member: manifests 0 … 1199, tagged a-<n>, the newer pushes.
    seed_manifests(
        &srv,
        template,
        high_id,
        "app",
        0..1_200,
        "2025-03-01",
        Some("a-"),
    )
    .await;
    // The lower member: manifests 1000 … 2599 (200 of them the higher
    // member's too), tagged b-<n>, pushed a month earlier.
    seed_manifests(
        &srv,
        template,
        low_id,
        "app",
        1_000..2_600,
        "2025-02-01",
        Some("b-"),
    )
    .await;
    // It also has the higher member's newest tag, on another manifest, and
    // its own newest push is a manifest the higher member holds.
    seed_tag(&srv, low_id, "app", "a-01199", 2_599).await;
    sqlx::query(
        "UPDATE oci_manifest SET created_at = '2025-02-20' \
         WHERE repository_id = $1 AND image = 'app' AND digest = $2",
    )
    .bind(low_id)
    .bind(seeded_digest(1_100))
    .execute(&srv.pool)
    .await
    .unwrap();

    let page = image_page(&srv, &group, "app").await;
    // 1,200 tags and as many manifests of the higher member, and what the
    // lower one adds: 1,600 tags (not `a-01199`) and 1,400 manifests.
    assert_eq!(page["tags_total"], 2_800);
    assert_eq!(page["manifests_total"], 2_600);
    // The newest 1,000 tags, by the push of the manifest a pull gets: the
    // higher member's a-00201 … a-01199 and the lower member's tag of the
    // manifest 1100, which the group serves from the higher member.
    let mut expected: Vec<String> = (201..1_200).map(|n| format!("a-{n:05}")).collect();
    expected.push("b-01100".to_string());
    assert_eq!(strings(&page["tags"], "tag"), expected);
    let tags = page["tags"].as_array().unwrap();
    assert_eq!(tags[998]["tag"], "a-01199");
    assert_eq!(tags[998]["digest"], seeded_digest(1_199).as_str());
    assert_eq!(tags[999]["digest"], seeded_digest(1_100).as_str());
    // Their manifests, then the newest other one: all the higher member's.
    let digests: Vec<String> = (200..1_200).rev().map(seeded_digest).collect();
    assert_eq!(strings(&page["manifests"], "digest"), digests);
    let manifests = page["manifests"].as_array().unwrap();
    assert!(manifests.iter().all(|m| m["source"] == high.as_str()));
    assert_eq!(manifests[99]["tags"], json!(["a-01100", "b-01100"]));
    assert_eq!(manifests[999]["tags"], json!([]));
    for tag in tags {
        assert!(
            manifests.iter().any(|m| m["digest"] == tag["digest"]),
            "{tag}: its manifest is listed"
        );
    }

    // Each member's own page still lists its own.
    let page = image_page(&srv, &low, "app").await;
    assert_eq!(page["tags_total"], 1_601);
    assert_eq!(page["manifests_total"], 1_600);
    let tags = page["tags"].as_array().unwrap();
    let shared = tags.iter().find(|t| t["tag"] == "a-01199").unwrap();
    assert_eq!(shared["digest"], seeded_digest(2_599).as_str());
    assert!(page["manifests"][0].get("source").is_none());
}

#[tokio::test]
async fn helm_charts_are_browsable() {
    let srv = common::start().await;
    let repo = repo_name("charts");
    let group = repo_name("group");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker"}),
    )
    .await;
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{group}/members"),
        json!({"member": repo, "priority": 10}),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/charts/demo");
    let (config, archive, manifest) = helm_chart("demo", "1.2.3");
    oci.push_blob(&name, &config).await;
    oci.push_blob(&name, &archive).await;
    let resp = oci
        .put_manifest(&name, "1.2.3", OCI_MANIFEST, &manifest)
        .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let digest = sha(&manifest);
    let image_digest = oci
        .push_image(&format!("{repo}/charts/app"), "1", "amd64", b"a layer")
        .await;

    let session = srv
        .login(srv.admin_user.as_deref().unwrap(), "adminpw")
        .await;
    let get = |path: String| {
        let request = session.apply(srv.client().get(format!("{}{path}", srv.base_url)));
        async move { request.send().await.unwrap() }
    };
    let detail: Value = get(format!("/browse/images/{repo}/charts/demo"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["manifests"][0]["artifact_type"], HELM_CONFIG);
    assert_eq!(detail["tags"][0]["tag"], "1.2.3");

    for (r, source) in [(&repo, None), (&group, Some(repo.as_str()))] {
        let resp = get(format!(
            "/browse/chart?repo={r}&image=charts/demo&digest={digest}"
        ))
        .await;
        assert_eq!(resp.status(), 200);
        let chart: Value = resp.json().await.unwrap();
        assert_eq!(chart["digest"], digest.as_str());
        assert_eq!(chart["metadata"]["name"], "demo");
        assert_eq!(chart["metadata"]["version"], "1.2.3");
        assert_eq!(chart["metadata"]["appVersion"], "2.0");
        assert_eq!(chart["metadata"]["description"], "The demo chart");
        assert_eq!(chart["readme"]["name"], "README.md");
        assert_eq!(chart["readme"]["text"], "# demo\n");
        assert_eq!(chart["readme"]["truncated"], false);
        assert_eq!(chart["values"]["text"], "replicas: 1\n");
        assert_eq!(chart["archive_stored"], true);
        assert_eq!(chart.get("source").and_then(Value::as_str), source);
    }

    // Not a chart, not there, not a digest.
    for query in [
        format!("repo={repo}&image=charts/app&digest={image_digest}"),
        format!("repo={repo}&image=charts/demo&digest={image_digest}"),
        format!("repo={repo}&image=charts/demo&digest=latest"),
        format!("repo={repo}&image=..&digest={digest}"),
    ] {
        let resp = get(format!("/browse/chart?{query}")).await;
        assert_eq!(resp.status(), 404, "{query}");
    }
    // Signed-in users only.
    let resp = srv
        .client()
        .get(format!(
            "{}/browse/chart?repo={repo}&image=charts/demo&digest={digest}",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // A proxy holds a chart's blobs once they are pulled: until then the
    // chart shows neither metadata nor README.
    let mock = MockRegistry::start().await;
    mock.put("charts/demo", "1.2.3", OCI_MANIFEST, &manifest);
    mock.put_blob(&config);
    mock.put_blob(&archive);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let proxied = format!("{proxy}/charts/demo");
    assert_eq!(oci.get(&proxied, "manifests/1.2.3").await.status(), 200);
    let chart_url = format!("/browse/chart?repo={proxy}&image=charts/demo&digest={digest}");
    let chart: Value = get(chart_url.clone()).await.json().await.unwrap();
    assert_eq!(chart["metadata"], Value::Null);
    assert_eq!(chart["readme"], Value::Null);
    assert_eq!(chart["archive_stored"], false);
    for blob in [&config, &archive] {
        let resp = oci.get(&proxied, &format!("blobs/{}", sha(blob))).await;
        assert_eq!(resp.status(), 200);
        resp.bytes().await.unwrap();
    }
    let chart: Value = get(chart_url).await.json().await.unwrap();
    assert_eq!(chart["metadata"]["appVersion"], "2.0");
    assert_eq!(chart["values"]["text"], "replicas: 1\n");
    assert_eq!(chart["archive_stored"], true);
}

#[tokio::test]
async fn cross_repository_mount_needs_read_on_the_source() {
    let srv = common::start().await;
    let a = repo_name("dock");
    let b = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": a, "kind": "hosted", "format": "docker"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": b, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let admin = admin_oci(&srv).await;
    let digest = admin.push_blob(&format!("{a}/src"), b"shared layer").await;

    // A user who may push to b but not read a cannot mount from a.
    let (user, secret, user_id) = user_with_token(&srv).await;
    grant(&srv, user_id, &b, "write").await;
    let dev = Oci::new(&srv, Some((user, secret)));
    let target = format!("{b}/dst");
    let token = dev
        .token(&[
            format!("repository:{target}:pull,push"),
            format!("repository:{a}/src:pull"),
        ])
        .await;
    let mount = |token: String| {
        let client = srv.client();
        let url = format!("{}/v2/{target}/blobs/uploads/", srv.base_url);
        let digest = digest.clone();
        let from = format!("{a}/src");
        async move {
            client
                .post(url)
                .query(&[("mount", digest.as_str()), ("from", from.as_str())])
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .send()
                .await
                .unwrap()
        }
    };
    assert_eq!(mount(token).await.status(), 202, "falls back to an upload");

    // The admin can.
    let token = admin
        .token(&[
            format!("repository:{target}:pull,push"),
            format!("repository:{a}/src:pull"),
        ])
        .await;
    let resp = mount(token).await;
    assert_eq!(resp.status(), 201);
    assert_eq!(
        admin
            .get(&target, &format!("blobs/{digest}"))
            .await
            .status(),
        200
    );
    // One blob, one reference per image that links it.
    let refs: i64 = sqlx::query_scalar("SELECT ref_count FROM blob WHERE sha256 = $1")
        .bind(digest.trim_start_matches("sha256:"))
        .fetch_one(&srv.pool)
        .await
        .unwrap();
    assert!(refs >= 2, "{refs}");

    // An offline source serves nothing, mounts included.
    let digest = admin.push_blob(&format!("{a}/src"), b"another layer").await;
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{a}"),
        json!({"online": false}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let token = admin
        .token(&[
            format!("repository:{target}:pull,push"),
            format!("repository:{a}/src:pull"),
        ])
        .await;
    let resp = srv
        .client()
        .post(format!("{}/v2/{target}/blobs/uploads/", srv.base_url))
        .query(&[("mount", digest.as_str()), ("from", &format!("{a}/src"))])
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202, "falls back to an upload");
}

/// The .NET SDK keeps one token per registry, asks for what a challenge
/// names, and sends a request again once: one challenge must cover a mount.
#[tokio::test]
async fn a_mounts_challenge_names_both_images() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let hidden = repo_name("dock");
    for name in [&repo, &hidden] {
        create_repo(
            &srv,
            json!({"name": name, "kind": "hosted", "format": "docker"}),
        )
        .await;
    }
    let (source, target) = (format!("{repo}/base"), format!("{repo}/app"));
    let admin = admin_oci(&srv).await;
    let digest = admin.push_blob(&source, b"base layer").await;
    let unreadable = admin
        .push_blob(&format!("{hidden}/base"), b"hidden layer")
        .await;

    let (user, secret, user_id) = user_with_token(&srv).await;
    grant(&srv, user_id, &repo, "write").await;
    let dev = Oci::new(&srv, Some((user, secret)));
    let mount = |auth: Option<String>, digest: &str, from: &str| {
        let mut req = srv
            .client()
            .post(format!("{}/v2/{target}/blobs/uploads/", srv.base_url))
            .query(&[("mount", digest), ("from", from)]);
        if let Some(token) = auth {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        async move { req.send().await.unwrap() }
    };
    let both = format!("repository:{target}:pull,push repository:{source}:pull");
    let pull = format!("repository:{target}:pull");
    let push = format!("repository:{target}:pull,push");
    let from_source = format!("repository:{source}:pull");

    // Whatever the token at hand lacks, the challenge names all of it.
    for (scopes, error) in [
        (None, false),
        (Some(&pull), true),
        (Some(&from_source), true),
        (Some(&push), true),
    ] {
        let auth = match scopes {
            Some(scope) => Some(dev.token(std::slice::from_ref(scope)).await),
            None => None,
        };
        let resp = mount(auth, &digest, &source).await;
        assert_eq!(resp.status(), 401, "{scopes:?}");
        let challenge = resp.headers()["www-authenticate"].to_str().unwrap();
        assert!(
            challenge.contains(&format!("scope=\"{both}\"")),
            "{scopes:?}: {challenge}"
        );
        assert_eq!(
            challenge.contains("error=\"insufficient_scope\""),
            error,
            "{scopes:?}: {challenge}"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["errors"][0]["code"], "UNAUTHORIZED", "{body}");
    }
    // The scope as the challenge says it, in one parameter, is enough.
    let token = dev.token(&[both]).await;
    assert_eq!(mount(Some(token), &digest, &source).await.status(), 201);

    // Nothing a new token would change is challenged: an image the caller may
    // not read, a blob the source does not hold, one the target has already.
    let token = dev.token(&[push]).await;
    for (digest, from, status) in [
        (&unreadable, format!("{hidden}/base"), 202),
        (&sha(b"nobody has it"), source.clone(), 202),
        (&digest, source.clone(), 201),
    ] {
        let resp = mount(Some(token.clone()), digest, &from).await;
        assert_eq!(resp.status(), status, "{digest} from {from}");
    }
}

#[tokio::test]
async fn host_based_routing_serves_a_repository_at_the_root() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let host = format!("{repo}.registry.test");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker", "host": host}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let digest = oci
        .push_image(&format!("{repo}/app"), "1", "amd64", b"hb layer")
        .await;

    // On its own host the image has its short name, and tokens are issued
    // for that host.
    let token: Value = srv
        .client()
        .get(format!("{}/v2/token", srv.base_url))
        .header(header::HOST, &host)
        .query(&[("scope", "repository:app:pull")])
        .basic_auth(
            srv.admin_user.clone().unwrap(),
            Some(oci.creds.as_ref().unwrap().1.clone()),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = srv
        .client()
        .get(format!("{}/v2/app/manifests/1", srv.base_url))
        .header(header::HOST, &host)
        .header(
            AUTHORIZATION,
            format!("Bearer {}", token["token"].as_str().unwrap()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());
    // The challenge on that host points at that host's realm.
    let resp = srv
        .client()
        .get(format!("{}/v2/", srv.base_url))
        .header(header::HOST, &host)
        .send()
        .await
        .unwrap();
    let challenge = resp.headers()[WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.contains(&format!("realm=\"http://{host}/v2/token\"")),
        "{challenge}"
    );
}

// ── Groups ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn groups_resolve_by_priority_and_push_to_the_writable_member() {
    let srv = common::start().await;
    let high = repo_name("dock");
    let low = repo_name("dock");
    let group = repo_name("group");
    for r in [&high, &low] {
        create_repo(
            &srv,
            json!({"name": r, "kind": "hosted", "format": "docker"}),
        )
        .await;
    }
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker", "writable_member": low}),
    )
    .await;
    for (member, priority) in [(&high, 10), (&low, 5)] {
        let resp = admin_post(
            &srv,
            &format!("/admin/repositories/{group}/members"),
            json!({"member": member, "priority": priority}),
        )
        .await;
        assert_eq!(resp.status(), 201);
    }
    let oci = admin_oci(&srv).await;
    let from_high = oci
        .push_image(&format!("{high}/app"), "1", "amd64", b"high")
        .await;
    oci.push_image(&format!("{low}/app"), "1", "amd64", b"low")
        .await;
    let only_low = oci
        .push_image(&format!("{low}/app"), "2", "amd64", b"low two")
        .await;

    let via = format!("{group}/app");
    let resp = oci.get(&via, "manifests/1").await;
    assert_eq!(resp.headers()["docker-content-digest"], from_high.as_str());
    let resp = oci.get(&via, "manifests/2").await;
    assert_eq!(resp.headers()["docker-content-digest"], only_low.as_str());
    let body: Value = oci.get(&via, "tags/list").await.json().await.unwrap();
    assert_eq!(body["tags"], json!(["1", "2"]));

    // A push to the group lands in the writable member.
    let pushed = oci
        .push_image(&via, "3", "amd64", b"pushed via group")
        .await;
    let resp = oci.get(&format!("{low}/app"), "manifests/3").await;
    assert_eq!(resp.headers()["docker-content-digest"], pushed.as_str());
    assert_eq!(
        oci.get(&format!("{high}/app"), "manifests/3")
            .await
            .status(),
        404
    );

    // A NuGet repository cannot join a docker group.
    let nuget = repo_name("nuget");
    create_repo(&srv, json!({"name": nuget, "kind": "hosted"})).await;
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{group}/members"),
        json!({"member": nuget, "priority": 1}),
    )
    .await;
    assert_eq!(resp.status(), 400);
}

/// A group's additional names address the group by path as its own name does:
/// pulls, pushes (to its writable member), tags, mounts and tokens name the
/// image as the client wrote it, and access is the group's.
#[tokio::test]
async fn a_group_is_served_under_its_additional_names() {
    let srv = common::start().await;
    let hosted = repo_name("dock");
    let group = repo_name("group");
    let short = repo_name("registry");
    let hosted_short = repo_name("images");
    create_repo(
        &srv,
        json!({
            "name": hosted, "kind": "hosted", "format": "docker",
            "additional_names": [hosted_short],
        }),
    )
    .await;
    let created = create_repo(
        &srv,
        json!({
            "name": group, "kind": "group", "format": "docker",
            "writable_member": hosted, "additional_names": [short],
        }),
    )
    .await;
    assert_eq!(created["additional_names"], json!([short]));
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{group}/members"),
        json!({"member": hosted, "priority": 10}),
    )
    .await;
    assert_eq!(resp.status(), 201);

    // A push under the additional name lands in the writable member; the
    // upload's `Location` keeps the name the client uses.
    let oci = admin_oci(&srv).await;
    let via = format!("{short}/team/app");
    let own = format!("{group}/team/app");
    let pushed = oci.push_image(&via, "1", "amd64", b"via registry").await;
    oci.push_blob_chunked(&via, &[b"one", b"two"]).await;
    let resp = oci
        .request(
            Method::POST,
            &format!("/v2/{via}/blobs/uploads/"),
            "pull,push",
            &via,
        )
        .await
        .send()
        .await
        .unwrap();
    let location = resp.headers()[LOCATION].to_str().unwrap();
    assert!(
        location.starts_with(&format!("/v2/{via}/blobs/uploads/")),
        "{location}"
    );
    for name in [&via, &own, &format!("{hosted}/team/app")] {
        let resp = oci.get(name, "manifests/1").await;
        assert_eq!(resp.status(), 200, "{name}");
        assert_eq!(resp.headers()["docker-content-digest"], pushed.as_str());
        let tags: Value = oci.get(name, "tags/list").await.json().await.unwrap();
        assert_eq!(tags, json!({"name": name, "tags": ["1"]}));
    }

    // A blob mounts from a hosted image under its additional name (a group
    // is no source of mounts, whatever its name).
    let source = format!("{hosted_short}/team/app");
    let layer = sha(b"via registry");
    let target = format!("{hosted}/other");
    let token = oci
        .token(&[
            format!("repository:{target}:pull,push"),
            format!("repository:{source}:pull"),
        ])
        .await;
    let resp = srv
        .client()
        .post(format!("{}/v2/{target}/blobs/uploads/", srv.base_url))
        .query(&[("mount", layer.as_str()), ("from", source.as_str())])
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);

    // Without a token, the challenge asks for the name as written; a token
    // for the one name is none for the other.
    let get = |name: &str, bearer: Option<String>| {
        let mut req = srv
            .client()
            .get(format!("{}/v2/{name}/manifests/1", srv.base_url));
        if let Some(bearer) = bearer {
            req = req.header(AUTHORIZATION, bearer);
        }
        async move { req.send().await.unwrap() }
    };
    let resp = get(&via, None).await;
    assert_eq!(resp.status(), 401);
    let challenge = resp.headers()[WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.contains(&format!("scope=\"repository:{via}:pull\"")),
        "{challenge}"
    );
    let resp = get(&own, Some(oci.bearer(&via, "pull").await)).await;
    assert_eq!(resp.status(), 401);

    // Access is the group's: a grant on it opens both names, none neither.
    let (user, secret, user_id) = user_with_token(&srv).await;
    let dev = Oci::new(&srv, Some((user, secret)));
    for name in [&via, &own] {
        assert_eq!(dev.get(name, "manifests/1").await.status(), 403, "{name}");
    }
    grant(&srv, user_id, &group, "read").await;
    grant(&srv, user_id, &hosted, "read").await;
    let dev = Oci::new(&srv, dev.creds);
    for name in [&via, &own] {
        assert_eq!(dev.get(name, "manifests/1").await.status(), 200, "{name}");
    }

    // Off the list, the name is unknown again: refused like any other name
    // that is no repository's.
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{group}"),
        json!({"additional_names": []}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let unknown = format!("{}/team/app", repo_name("none"));
    for name in [&via, &unknown] {
        assert_eq!(oci.get(name, "manifests/1").await.status(), 403, "{name}");
    }
    assert_eq!(oci.get(&own, "manifests/1").await.status(), 200);
}

/// A member scoped to image names (#743) serves a group those images alone:
/// for any other image the group passes it over, also for its tags, and the
/// next member serves it.
#[tokio::test]
async fn a_scoped_member_serves_a_group_only_its_images() {
    let srv = common::start().await;
    let team = repo_name("dock");
    let other = repo_name("dock");
    let group = repo_name("group");
    for r in [&team, &other] {
        create_repo(
            &srv,
            json!({"name": r, "kind": "hosted", "format": "docker"}),
        )
        .await;
    }
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker"}),
    )
    .await;
    for (member, priority, packages) in [(&team, 10, json!(["team/*"])), (&other, 5, json!([]))] {
        let resp = admin_post(
            &srv,
            &format!("/admin/repositories/{group}/members"),
            json!({"member": member, "priority": priority, "packages": packages}),
        )
        .await;
        assert_eq!(resp.status(), 201);
    }
    let oci = admin_oci(&srv).await;
    oci.push_image(&format!("{team}/app"), "1", "amd64", b"team app")
        .await;
    oci.push_image(&format!("{team}/app"), "2", "amd64", b"team app two")
        .await;
    let other_app = oci
        .push_image(&format!("{other}/app"), "1", "amd64", b"other app")
        .await;
    let team_svc = oci
        .push_image(&format!("{team}/team/svc"), "1", "amd64", b"team svc")
        .await;

    // `app` is outside the scope of the higher-priority member.
    let via = format!("{group}/app");
    let resp = oci.get(&via, "manifests/1").await;
    assert_eq!(resp.headers()["docker-content-digest"], other_app.as_str());
    assert_eq!(oci.get(&via, "manifests/2").await.status(), 404);
    let body: Value = oci.get(&via, "tags/list").await.json().await.unwrap();
    assert_eq!(body["tags"], json!(["1"]));

    // `team/svc` is inside it.
    let resp = oci.get(&format!("{group}/team/svc"), "manifests/1").await;
    assert_eq!(resp.headers()["docker-content-digest"], team_svc.as_str());
}

/// A docker group names its writable member by id (#219): renaming the
/// member keeps group pushes going to it, and a repository created later
/// under its old name does not become the push target.
#[tokio::test]
async fn a_group_keeps_its_writable_member_through_a_rename() {
    let srv = common::start().await;
    let member = repo_name("dock");
    let renamed = repo_name("dock");
    let group = repo_name("group");
    create_repo(
        &srv,
        json!({"name": member, "kind": "hosted", "format": "docker"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker", "writable_member": member}),
    )
    .await;
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{group}/members"),
        json!({"member": member, "priority": 5}),
    )
    .await;
    assert_eq!(resp.status(), 201);

    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{member}"),
        json!({"name": renamed}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let (u, p) = srv.admin_basic();
    let shown: Value = srv
        .client()
        .get(format!("{}/admin/repositories/{group}", srv.base_url))
        .basic_auth(&u, Some(&p))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(shown["writable_member"], renamed.as_str(), "{shown}");

    // A new repository under the old name, in the group too.
    create_repo(
        &srv,
        json!({"name": member, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{group}/members"),
        json!({"member": member, "priority": 10}),
    )
    .await;
    assert_eq!(resp.status(), 201);

    let oci = admin_oci(&srv).await;
    let pushed = oci
        .push_image(&format!("{group}/app"), "1", "amd64", b"pushed via group")
        .await;
    let resp = oci.get(&format!("{renamed}/app"), "manifests/1").await;
    assert_eq!(resp.headers()["docker-content-digest"], pushed.as_str());
    assert_eq!(
        oci.get(&format!("{member}/app"), "manifests/1")
            .await
            .status(),
        404
    );
}

// ── Proxies ─────────────────────────────────────────────────────────────────

/// A minimal upstream registry: Docker token auth, fixed content, and
/// switches to go down or serve corrupted content.
#[derive(Default)]
struct MockRegistry {
    manifests: Mutex<HashMap<String, (String, Vec<u8>)>>,
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    down: AtomicBool,
    corrupt: AtomicBool,
    /// Redirect authorized blob GETs to this base URL.
    redirect_blobs: Mutex<Option<String>>,
    /// Answer every blob `HEAD` with 200, whether the blob exists or not.
    lie_on_head: AtomicBool,
    manifest_gets: AtomicUsize,
    blob_gets: AtomicUsize,
    token_requests: AtomicUsize,
    base: Mutex<String>,
    /// Tag lists: at most this many tags per page, with a `Link` to the
    /// next one.
    tag_page: Mutex<Option<usize>>,
    /// Tag lists: answer an `n` above this with 400.
    max_tags_n: Mutex<Option<usize>>,
    /// The query of every tag list request.
    tag_queries: Mutex<Vec<String>>,
    /// Hold every manifest `GET` this long before answering.
    manifest_delay: Mutex<std::time::Duration>,
    /// Hold every blob `GET` this long before answering.
    blob_delay: Mutex<std::time::Duration>,
    /// Send the first half of every blob `GET`, then wait for a permit of
    /// this before the rest.
    blob_hold: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// Send the first half of every blob `GET`, then drop the connection.
    cut_blobs: AtomicBool,
}

impl MockRegistry {
    async fn start() -> Arc<Self> {
        let mock = Arc::new(MockRegistry::default());
        let state = mock.clone();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let state = state.clone();
            async move { state.serve(req).await }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        *mock.base.lock().unwrap() = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        mock
    }

    fn base(&self) -> String {
        self.base.lock().unwrap().clone()
    }

    fn put(&self, name: &str, tag: &str, media_type: &str, body: &[u8]) {
        let mut m = self.manifests.lock().unwrap();
        m.insert(format!("{name}:{tag}"), (media_type.into(), body.to_vec()));
        m.insert(
            format!("{name}:{}", sha(body)),
            (media_type.into(), body.to_vec()),
        );
    }

    fn put_blob(&self, body: &[u8]) {
        self.blobs.lock().unwrap().insert(sha(body), body.to_vec());
    }

    async fn serve(&self, req: axum::extract::Request) -> Response {
        let path = req.uri().path().to_string();
        if path == "/token" {
            self.token_requests.fetch_add(1, Ordering::SeqCst);
            let ok = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                == Some("Basic dXBzdHJlYW06c2VjcmV0"); // upstream:secret
            if !ok {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            return axum::Json(json!({"token": "good-token", "expires_in": 300})).into_response();
        }
        if self.down.load(Ordering::SeqCst) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let authorized = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            == Some("Bearer good-token");
        if !authorized {
            let mut resp = StatusCode::UNAUTHORIZED.into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_str(&format!(
                    "Bearer realm=\"{}/token\",service=\"mock\"",
                    self.base()
                ))
                .unwrap(),
            );
            return resp;
        }
        let head = req.method() == Method::HEAD;
        match forge_format_docker::path::parse(&path) {
            Some(forge_format_docker::path::Endpoint::Manifest { name, reference }) => {
                let found = self
                    .manifests
                    .lock()
                    .unwrap()
                    .get(&format!("{name}:{reference}"))
                    .cloned();
                let Some((media_type, mut body)) = found else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                if !head {
                    self.manifest_gets.fetch_add(1, Ordering::SeqCst);
                    let delay = *self.manifest_delay.lock().unwrap();
                    tokio::time::sleep(delay).await;
                }
                let digest = sha(&body);
                if self.corrupt.load(Ordering::SeqCst) {
                    body.push(b' ');
                }
                let mut headers = HeaderMap::new();
                headers.insert(header::CONTENT_TYPE, media_type.parse().unwrap());
                headers.insert("docker-content-digest", digest.parse().unwrap());
                (
                    headers,
                    if head {
                        Body::empty()
                    } else {
                        Body::from(body)
                    },
                )
                    .into_response()
            }
            Some(forge_format_docker::path::Endpoint::Blob { digest, .. }) => {
                if head && self.lie_on_head.load(Ordering::SeqCst) {
                    return StatusCode::OK.into_response();
                }
                let Some(mut body) = self.blobs.lock().unwrap().get(&digest).cloned() else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                if head {
                    return StatusCode::OK.into_response();
                }
                if let Some(to) = self.redirect_blobs.lock().unwrap().clone() {
                    let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
                    resp.headers_mut().insert(
                        header::LOCATION,
                        HeaderValue::from_str(&format!("{to}{path}")).unwrap(),
                    );
                    return resp;
                }
                self.blob_gets.fetch_add(1, Ordering::SeqCst);
                let delay = *self.blob_delay.lock().unwrap();
                tokio::time::sleep(delay).await;
                if self.corrupt.load(Ordering::SeqCst) {
                    body.push(0);
                }
                if self.cut_blobs.load(Ordering::SeqCst) {
                    let length = body.len();
                    body.truncate(length / 2);
                    let cut = futures_util::stream::iter([
                        Ok::<_, std::io::Error>(body),
                        Err(std::io::Error::other("connection lost")),
                    ]);
                    return (
                        [(header::CONTENT_LENGTH, length.to_string())],
                        Body::from_stream(cut),
                    )
                        .into_response();
                }
                let Some(hold) = self.blob_hold.lock().unwrap().clone() else {
                    return body.into_response();
                };
                let length = body.len();
                let rest = body.split_off(length / 2);
                let halves = futures_util::stream::iter([Ok::<_, std::io::Error>(body)]).chain(
                    futures_util::stream::once(async move {
                        hold.acquire().await.unwrap().forget();
                        Ok(rest)
                    }),
                );
                (
                    [(header::CONTENT_LENGTH, length.to_string())],
                    Body::from_stream(halves),
                )
                    .into_response()
            }
            Some(forge_format_docker::path::Endpoint::TagsList { name }) => {
                let query = req.uri().query().unwrap_or_default().to_string();
                self.tag_queries.lock().unwrap().push(query.clone());
                let mut n: Option<usize> = None;
                let mut last: Option<String> = None;
                for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                    match key.as_ref() {
                        "n" => n = value.parse().ok(),
                        "last" => last = Some(value.into_owned()),
                        _ => {}
                    }
                }
                if n.zip(*self.max_tags_n.lock().unwrap())
                    .is_some_and(|(n, max)| n > max)
                {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let mut tags: Vec<String> = self
                    .manifests
                    .lock()
                    .unwrap()
                    .keys()
                    .filter_map(|k| k.strip_prefix(&format!("{name}:")).map(str::to_string))
                    .filter(|t| !t.starts_with("sha256:"))
                    .filter(|t| last.as_ref().is_none_or(|l| t > l))
                    .collect();
                tags.sort();
                let page = match (n, *self.tag_page.lock().unwrap()) {
                    (Some(n), Some(cap)) => Some(n.min(cap)),
                    (n, cap) => n.or(cap),
                };
                let mut resp_headers = HeaderMap::new();
                if let Some(page) = page.filter(|&page| tags.len() > page) {
                    tags.truncate(page);
                    let next = format!(
                        "</v2/{name}/tags/list?n={page}&last={}>; rel=\"next\"",
                        tags.last().unwrap()
                    );
                    resp_headers.insert(header::LINK, next.parse().unwrap());
                }
                (
                    resp_headers,
                    axum::Json(json!({"name": name, "tags": tags})),
                )
                    .into_response()
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    }
}

/// A proxy's tag list follows the upstream's own pages (`Link:
/// rel="next"`) to fill the client's page, and passes on that there are
/// more; an upstream that refuses a large `n` is asked without one (#216).
#[tokio::test]
async fn proxy_tag_lists_follow_the_upstream_pages() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let manifest = image(&config("amd64"), &[b"paged layer"]);
    for i in 0..7 {
        mock.put("team/paged", &format!("t{i}"), OCI_MANIFEST, &manifest);
    }
    *mock.tag_page.lock().unwrap() = Some(3);
    *mock.max_tags_n.lock().unwrap() = Some(1000);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/team/paged");

    let resp = oci.get(&name, "tags/list?n=5").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()["link"],
        format!("</v2/{name}/tags/list?n=5&last=t4>; rel=\"next\"").as_str()
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tags"], json!(["t0", "t1", "t2", "t3", "t4"]));
    let resp = oci.get(&name, "tags/list?n=5&last=t4").await;
    assert!(resp.headers().get("link").is_none());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tags"], json!(["t5", "t6"]));

    // Without `n`: Forge's default page is more than this upstream allows.
    mock.tag_queries.lock().unwrap().clear();
    let resp = oci.get(&name, "tags/list").await;
    assert!(resp.headers().get("link").is_none());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["tags"],
        json!(["t0", "t1", "t2", "t3", "t4", "t5", "t6"])
    );
    assert_eq!(
        *mock.tag_queries.lock().unwrap(),
        ["n=10001", "", "n=3&last=t2", "n=3&last=t5"]
    );
}

/// An upstream that pages in steps too small to fill a page within the
/// pages a proxy follows: the proxy passes on that there are more, and a
/// group holding it ends its page at the proxy's last tag, so the next
/// page lists what the proxy left out before any later tag of another
/// member (#216).
#[tokio::test]
async fn group_tag_lists_end_where_a_member_left_tags_out() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let manifest = image(&config("amd64"), &[b"many layer"]);
    for i in 0..12 {
        mock.put("team/many", &format!("t{i:02}"), OCI_MANIFEST, &manifest);
    }
    *mock.tag_page.lock().unwrap() = Some(1);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let hosted = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": hosted, "kind": "hosted", "format": "docker"}),
    )
    .await;
    // Served from both members (with `prefer_hosted`, the hosted image
    // would hide the proxy's).
    let group = repo_name("group");
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker", "prefer_hosted": false}),
    )
    .await;
    for (member, priority) in [(&hosted, 2), (&proxy, 1)] {
        let resp = admin_post(
            &srv,
            &format!("/admin/repositories/{group}/members"),
            json!({"member": member, "priority": priority}),
        )
        .await;
        assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    }
    let oci = admin_oci(&srv).await;
    oci.push_image(
        &format!("{hosted}/team/many"),
        "zz",
        "amd64",
        b"hosted many",
    )
    .await;

    let first_ten: Vec<String> = (0..10).map(|i| format!("t{i:02}")).collect();
    let resp = oci.get(&format!("{proxy}/team/many"), "tags/list").await;
    assert_eq!(
        resp.headers()["link"],
        format!("</v2/{proxy}/team/many/tags/list?n=10000&last=t09>; rel=\"next\"").as_str()
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tags"], json!(first_ten));

    let name = format!("{group}/team/many");
    let resp = oci.get(&name, "tags/list").await;
    assert_eq!(
        resp.headers()["link"],
        format!("</v2/{name}/tags/list?n=10000&last=t09>; rel=\"next\"").as_str()
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["tags"],
        json!(first_ten),
        "zz waits for the proxy's rest"
    );
    let resp = oci.get(&name, "tags/list?n=10000&last=t09").await;
    assert!(resp.headers().get("link").is_none());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tags"], json!(["t10", "t11", "zz"]));
}

/// A docker proxy repointed while it fetches from its previous upstream
/// caches nothing of that fetch: the repoint purges the cache, and what the
/// previous upstream served must not land in it after the purge (#217).
#[tokio::test]
async fn a_fetch_from_the_previous_upstream_is_not_cached_after_a_repoint() {
    let srv = common::start().await;
    let old = MockRegistry::start().await;
    let new = MockRegistry::start().await;
    let cfg = config("amd64");
    let manifest = image(&cfg, &[b"previous upstream layer"]);
    old.put("library/base", "1.0", OCI_MANIFEST, &manifest);
    *old.manifest_delay.lock().unwrap() = std::time::Duration::from_secs(2);
    let proxy = repo_name("proxy");
    let created = create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": old.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = Arc::new(admin_oci(&srv).await);
    let name = format!("{proxy}/library/base");

    let pull = tokio::spawn({
        let oci = oci.clone();
        let name = name.clone();
        async move { oci.get(&name, "manifests/1.0").await.status() }
    });
    for _ in 0..200 {
        if old.manifest_gets.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        old.manifest_gets.load(Ordering::SeqCst),
        1,
        "the fetch is under way"
    );
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{proxy}"),
        json!({"remote_url": new.base()}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());

    assert_eq!(pull.await.unwrap(), 503, "asked to retry");
    let rows: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM oci_tag WHERE repository_id = $1), \
                (SELECT count(*) FROM oci_manifest WHERE repository_id = $1)",
    )
    .bind(repo_id)
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert_eq!(rows, (0, 0), "no tag or manifest of the previous upstream");
}

/// A proxy's first download of a layer may take longer than
/// `server.request_timeout_seconds`: the download, bounded by
/// `proxy.download_timeout_seconds`, extends its request's deadline, so a
/// large layer from a slow upstream gets cached (#220). A slow metadata
/// request still ends at the request timeout.
#[tokio::test]
async fn a_slow_layer_download_outlasts_the_request_timeout() {
    let srv = common::start_with(
        common::pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            server_extra: Some("request_timeout_seconds = 1\n".into()),
            ..Default::default()
        },
    )
    .await;
    let mock = MockRegistry::start().await;
    let cfg = config("amd64");
    let layer = format!("a slow layer {}", unique()).into_bytes();
    let manifest = image(&cfg, &[&layer]);
    mock.put("library/slow", "1.0", OCI_MANIFEST, &manifest);
    mock.put_blob(&layer);
    *mock.blob_delay.lock().unwrap() = std::time::Duration::from_secs(2);
    *mock.manifest_delay.lock().unwrap() = std::time::Duration::from_secs(2);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/library/slow");

    let resp = oci.get(&name, &format!("blobs/{}", sha(&layer))).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), layer.as_slice());
    assert_eq!(
        oci.get(&name, &format!("blobs/{}", sha(&layer)))
            .await
            .status(),
        200
    );
    assert_eq!(mock.blob_gets.load(Ordering::SeqCst), 1, "cached");

    assert_eq!(oci.get(&name, "manifests/1.0").await.status(), 408);
}

/// A layer of `mib` MiB (more than a config, which a proxy stores before
/// it serves it), unique to the test.
fn big_layer(mib: usize) -> Vec<u8> {
    let mut layer = format!("a big layer {} ", unique()).into_bytes();
    let len = mib * 1024 * 1024;
    layer.extend((layer.len()..len).map(|i| (i % 251) as u8));
    layer
}

/// Read `resp`'s body until `len` bytes have arrived.
async fn read_some(resp: &mut reqwest::Response, len: usize) -> Vec<u8> {
    let mut got = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while got.len() < len {
            let chunk = resp.chunk().await.unwrap().expect("the body goes on");
            got.extend_from_slice(&chunk);
        }
    })
    .await
    .expect("arrived before the upstream sent the rest");
    got
}

/// How many blobs `proxy` has linked.
async fn links(srv: &TestServer, proxy: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM oci_blob_link l JOIN repository r ON r.id = l.repository_id \
         WHERE r.name = $1",
    )
    .bind(proxy)
    .fetch_one(&srv.pool)
    .await
    .unwrap()
}

/// Whether `proxy` has linked a blob, waiting up to 10 s for it: a layer
/// served while it downloads is linked after its last byte is served.
async fn linked_soon(srv: &TestServer, proxy: &str) -> bool {
    for _ in 0..500 {
        if links(srv, proxy).await > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// A proxy serves a layer it does not hold yet while it downloads it: the
/// client receives what has arrived before the upstream sends the rest,
/// another pull and a range of it are served from the same download, and
/// the layer is cached once it is verified (#679).
#[tokio::test]
async fn a_proxy_serves_a_layer_while_it_downloads_it() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let layer = big_layer(3);
    let half = layer.len() / 2;
    mock.put_blob(&layer);
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    *mock.blob_hold.lock().unwrap() = Some(hold.clone());
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/library/big");
    let digest = sha(&layer);
    let path = format!("blobs/{digest}");

    let mut first = oci.get(&name, &path).await;
    assert_eq!(first.status(), 200);
    assert_eq!(first.content_length(), Some(layer.len() as u64));
    assert_eq!(first.headers()["docker-content-digest"], digest.as_str());
    assert_eq!(read_some(&mut first, half).await, &layer[..half]);

    // Joining the download: what has arrived at once.
    let mut second = oci.get(&name, &path).await;
    assert_eq!(second.status(), 200);
    assert_eq!(read_some(&mut second, half).await, &layer[..half]);
    let range = oci
        .request(Method::GET, &format!("/v2/{name}/{path}"), "pull", &name)
        .await
        .header(header::RANGE, "bytes=100-199")
        .send()
        .await
        .unwrap();
    assert_eq!(range.status(), 206);
    assert_eq!(range.bytes().await.unwrap().as_ref(), &layer[100..200]);
    let head = oci.head(&name, &path).await;
    assert_eq!(head.status(), 200);
    assert_eq!(
        head.headers()[header::CONTENT_LENGTH],
        layer.len().to_string().as_str()
    );
    assert_eq!(mock.blob_gets.load(Ordering::SeqCst), 1, "one download");
    assert_eq!(
        links(&srv, &proxy).await,
        0,
        "not cached before it is verified"
    );

    hold.add_permits(1);
    for resp in [first, second] {
        let rest = resp.bytes().await.unwrap();
        assert_eq!(rest.as_ref(), &layer[half..]);
    }
    assert!(linked_soon(&srv, &proxy).await, "cached");
    let cached = oci.get(&name, &path).await;
    assert_eq!(cached.bytes().await.unwrap().as_ref(), layer.as_slice());
    assert_eq!(mock.blob_gets.load(Ordering::SeqCst), 1, "from the cache");
}

/// A layer a proxy serves while it downloads it, and that turns out not to
/// match its digest, ends every response before its last byte and is not
/// cached: the next pull downloads it again (#679).
#[tokio::test]
async fn a_downloading_layer_that_does_not_match_its_digest_is_cut_short() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let layer = big_layer(2);
    mock.put_blob(&layer);
    // The upstream appends a byte: one more than the layer, as declared.
    mock.corrupt.store(true, Ordering::SeqCst);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/library/corrupt");
    let digest = sha(&layer);
    let path = format!("blobs/{digest}");

    let resp = oci.get(&name, &path).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.content_length(), Some(layer.len() as u64 + 1));
    assert!(resp.bytes().await.is_err(), "cut short");
    assert_eq!(links(&srv, &proxy).await, 0, "not cached");

    mock.corrupt.store(false, Ordering::SeqCst);
    let resp = oci.get(&name, &path).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), layer.as_slice());
    assert_eq!(mock.blob_gets.load(Ordering::SeqCst), 2, "downloaded again");
    assert!(linked_soon(&srv, &proxy).await, "cached");
}

/// A group of two proxies whose first member's upstream breaks off in the
/// middle of a layer, or sends bytes that do not match its digest: the pull
/// that reaches it is cut short (the layer is served while it downloads),
/// and the client's retry is served by the second member, which caches the
/// layer. The first member is not asked again (#791).
#[tokio::test]
async fn a_group_retries_a_layer_from_the_next_member_after_a_failed_download() {
    group_falls_back_after_a_failed_download(Failing::Reset).await;
}

#[tokio::test]
async fn a_group_retries_a_layer_from_the_next_member_after_a_wrong_download() {
    group_falls_back_after_a_failed_download(Failing::WrongBytes).await;
}

/// How the first member's upstream fails a layer.
enum Failing {
    Reset,
    WrongBytes,
}

async fn group_falls_back_after_a_failed_download(failing: Failing) {
    let srv = common::start().await;
    let layer = big_layer(2);
    let (a, b) = (MockRegistry::start().await, MockRegistry::start().await);
    a.put_blob(&layer);
    b.put_blob(&layer);
    match failing {
        Failing::Reset => a.cut_blobs.store(true, Ordering::SeqCst),
        Failing::WrongBytes => a.corrupt.store(true, Ordering::SeqCst),
    }
    let (proxy_a, proxy_b) = (repo_name("proxy-a"), repo_name("proxy-b"));
    for (proxy, mock) in [(&proxy_a, &a), (&proxy_b, &b)] {
        create_repo(
            &srv,
            json!({
                "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
                "upstream_username": "upstream", "upstream_password": "secret",
            }),
        )
        .await;
    }
    let group = repo_name("image-group");
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker"}),
    )
    .await;
    for (member, priority) in [(&proxy_a, 20), (&proxy_b, 10)] {
        assert_eq!(
            admin_post(
                &srv,
                &format!("/admin/repositories/{group}/members"),
                json!({"member": member, "priority": priority}),
            )
            .await
            .status(),
            201
        );
    }
    let oci = admin_oci(&srv).await;
    let name = format!("{group}/library/fallback");
    let digest = sha(&layer);
    let path = format!("blobs/{digest}");

    // From the first member, served while it downloads: cut short.
    let resp = oci.get(&name, &path).await;
    assert_eq!(resp.status(), 200);
    assert!(resp.bytes().await.is_err(), "cut short");
    assert_eq!(a.blob_gets.load(Ordering::SeqCst), 1);
    assert_eq!(b.blob_gets.load(Ordering::SeqCst), 0);

    // The client's retry: from the second member.
    let resp = oci.get(&name, &path).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.content_length(), Some(layer.len() as u64));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), layer.as_slice());
    assert_eq!(a.blob_gets.load(Ordering::SeqCst), 1, "not asked again");
    assert_eq!(b.blob_gets.load(Ordering::SeqCst), 1);
    assert!(linked_soon(&srv, &proxy_b).await, "cached from the second");
    assert_eq!(
        links(&srv, &proxy_a).await,
        0,
        "nothing cached from the first"
    );

    // And served from that cache.
    let resp = oci.get(&name, &path).await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), layer.as_slice());
    assert_eq!(b.blob_gets.load(Ordering::SeqCst), 1, "from the cache");
}

/// An upstream that loses the connection in the middle of a small blob (one
/// Forge stages before it answers) is the upstream's failure: 503, not 500,
/// and nothing is cached (#689).
#[tokio::test]
async fn an_upstream_cut_short_mid_blob_is_unreachable() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let config = br#"{"architecture":"amd64","os":"linux"}"#.repeat(64);
    mock.put_blob(&config);
    mock.cut_blobs.store(true, Ordering::SeqCst);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/library/cut");
    let path = format!("blobs/{}", sha(&config));

    let resp = oci.get(&name, &path).await;
    assert_eq!(resp.status(), 503);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body.to_string()
            .contains("the upstream registry is unreachable"),
        "{body}"
    );
    assert_eq!(links(&srv, &proxy).await, 0, "not cached");

    mock.cut_blobs.store(false, Ordering::SeqCst);
    let resp = oci.get(&name, &path).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), config.as_slice());
}

/// A client that stops reading a layer a proxy serves while it downloads it
/// holds none of the staging space once the layer is stored, and reads the
/// rest from the store when it goes on (#763).
#[tokio::test]
async fn a_stalled_pull_of_a_downloading_layer_releases_its_staging_space_once_stored() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    // Far more than the sockets between the server and the client buffer:
    // the server cannot end its response to a client that stops reading.
    let layer = big_layer(32);
    mock.put_blob(&layer);
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    *mock.blob_hold.lock().unwrap() = Some(hold.clone());
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/library/stalled");
    let path = format!("blobs/{}", sha(&layer));
    let staged = || srv.state.cas.staging().usage().expect("a staging budget").0;

    let mut stalled = oci.get(&name, &path).await;
    assert_eq!(stalled.status(), 200);
    let mut got = read_some(&mut stalled, 1024 * 1024).await;
    assert!(
        staged() >= layer.len() as u64,
        "the layer's size is reserved while it downloads"
    );

    // The client stops reading; the upstream sends the rest, and the layer
    // is verified and stored.
    hold.add_permits(1);
    assert!(linked_soon(&srv, &proxy).await, "cached");
    let mut released = false;
    for _ in 0..500 {
        if staged() == 0 {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        released,
        "the staging space is released while the client has not read the layer: {} bytes held",
        staged()
    );

    // The client reads on, from the stored layer.
    got.extend_from_slice(&stalled.bytes().await.expect("the whole layer"));
    assert!(
        got == layer,
        "the layer the client receives is the upstream's"
    );
    assert_eq!(mock.blob_gets.load(Ordering::SeqCst), 1, "one download");
}

#[tokio::test]
async fn proxies_cache_verify_and_serve_stale_tags() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let cfg = config("amd64");
    let layer = b"upstream layer".to_vec();
    let manifest = image(&cfg, &[&layer]);
    mock.put("library/base", "1.0", OCI_MANIFEST, &manifest);
    mock.put_blob(&cfg);
    mock.put_blob(&layer);

    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
            "metadata_ttl_seconds": 0
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/library/base");

    let resp = oci.get(&name, "manifests/1.0").await;
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
    let digest = sha(&manifest);
    let resp = oci.get(&name, "manifests/1.0").await;
    assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());
    assert_eq!(
        oci.get(&name, &format!("blobs/{}", sha(&layer)))
            .await
            .bytes()
            .await
            .unwrap()
            .as_ref(),
        layer.as_slice()
    );
    assert_eq!(
        oci.get(&name, &format!("blobs/{}", sha(&cfg)))
            .await
            .status(),
        200
    );
    assert!(
        mock.token_requests.load(Ordering::SeqCst) >= 1,
        "upstream token flow used"
    );

    // Blobs are served from the cache; tags re-validate (TTL 0) with HEAD.
    let gets_before = mock.blob_gets.load(Ordering::SeqCst);
    let manifest_gets_before = mock.manifest_gets.load(Ordering::SeqCst);
    assert_eq!(
        oci.get(&name, &format!("blobs/{}", sha(&layer)))
            .await
            .status(),
        200
    );
    assert_eq!(oci.get(&name, "manifests/1.0").await.status(), 200);
    assert_eq!(mock.blob_gets.load(Ordering::SeqCst), gets_before);
    assert_eq!(
        mock.manifest_gets.load(Ordering::SeqCst),
        manifest_gets_before,
        "HEAD only"
    );
    // The platform arrived with the config blob.
    let summary: Value = sqlx::query_scalar(
        "SELECT summary FROM oci_manifest m JOIN repository r ON r.id = m.repository_id WHERE r.name = $1",
    )
    .bind(&proxy)
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert_eq!(summary["platform"], "linux/amd64");

    // Upstream down: the cached tag is served; an uncached one is 503.
    mock.down.store(true, Ordering::SeqCst);
    let resp = oci.get(&name, "manifests/1.0").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());
    assert_eq!(oci.get(&name, "manifests/2.0").await.status(), 503);
    mock.down.store(false, Ordering::SeqCst);

    // The upstream moves the tag: the proxy follows.
    let cfg2 = config("arm64");
    let manifest2 = image(&cfg2, &[&layer]);
    mock.put("library/base", "1.0", OCI_MANIFEST, &manifest2);
    mock.put_blob(&cfg2);
    let resp = oci.get(&name, "manifests/1.0").await;
    assert_eq!(
        resp.headers()["docker-content-digest"],
        sha(&manifest2).as_str()
    );

    // Content that does not match its digest is never cached or served.
    mock.put("library/other", "1", OCI_MANIFEST, &manifest);
    mock.corrupt.store(true, Ordering::SeqCst);
    let other = format!("{proxy}/library/other");
    assert_eq!(oci.get(&other, "manifests/1").await.status(), 503);
    let fresh_layer = b"never cached".to_vec();
    mock.put_blob(&fresh_layer);
    assert_eq!(
        oci.get(&name, &format!("blobs/{}", sha(&fresh_layer)))
            .await
            .status(),
        503
    );
    mock.corrupt.store(false, Ordering::SeqCst);
    assert_eq!(oci.get(&other, "manifests/1").await.status(), 200);

    // Unknown upstream content is a 404, and the tag list is the upstream's.
    assert_eq!(oci.get(&name, "manifests/nope").await.status(), 404);
    let body: Value = oci.get(&name, "tags/list").await.json().await.unwrap();
    assert_eq!(body["tags"], json!(["1.0"]));

    // A proxy is read-only.
    let resp = oci
        .request(
            Method::POST,
            &format!("/v2/{name}/blobs/uploads/"),
            "pull,push",
            &name,
        )
        .await
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 405);

    // An offline proxy serves its cache only.
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{proxy}"),
        json!({"online": false}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(oci.get(&name, "manifests/1.0").await.status(), 200);
    assert_eq!(
        oci.get(&format!("{proxy}/library/never"), "manifests/1")
            .await
            .status(),
        404
    );
}

/// A host that challenges every request, naming its own token realm, and
/// counts the token requests it gets.
async fn challenging_host() -> (String, Arc<AtomicUsize>) {
    let tokens = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (count, realm) = (tokens.clone(), format!("{base}/token"));
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let (count, realm) = (count.clone(), realm.clone());
        async move {
            if req.uri().path() == "/token" {
                count.fetch_add(1, Ordering::SeqCst);
                return axum::Json(json!({"token": "foreign"})).into_response();
            }
            let mut resp = StatusCode::UNAUTHORIZED.into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_str(&format!("Bearer realm=\"{realm}\",service=\"x\"")).unwrap(),
            );
            resp
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, tokens)
}

#[tokio::test]
async fn a_challenge_from_a_redirect_hop_is_not_followed() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let cfg = config("amd64");
    let layer = b"redirected layer".to_vec();
    let manifest = image(&cfg, &[&layer]);
    mock.put("library/base", "1", OCI_MANIFEST, &manifest);
    mock.put_blob(&layer);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret"
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let name = format!("{proxy}/library/base");
    // The upstream's own token is cached for the image.
    assert_eq!(oci.get(&name, "manifests/1").await.status(), 200);

    // The upstream redirects the blob to a host that challenges in turn:
    // the proxy's credentials never go to the realm that host names.
    let (host, token_requests) = challenging_host().await;
    *mock.redirect_blobs.lock().unwrap() = Some(host);
    let resp = oci.get(&name, &format!("blobs/{}", sha(&layer))).await;
    assert_ne!(resp.status(), 200);
    assert_eq!(token_requests.load(Ordering::SeqCst), 0);
}

/// An administrator's cache invalidation re-validates a proxy's tags and
/// forgets the upstream's "not found" answers before their TTLs run out.
#[tokio::test]
async fn invalidating_a_proxy_cache_asks_the_upstream_again() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let cfg = config("amd64");
    let layer = b"invalidated layer".to_vec();
    let manifest = image(&cfg, &[&layer]);
    mock.put("library/base", "1.0", OCI_MANIFEST, &manifest);
    mock.put("library/other", "1.0", OCI_MANIFEST, &manifest);
    mock.put_blob(&cfg);
    mock.put_blob(&layer);

    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
            "metadata_ttl_seconds": 3600, "not_found_ttl_seconds": 3600
        }),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let (base, other) = (
        format!("{proxy}/library/base"),
        format!("{proxy}/library/other"),
    );
    assert_eq!(oci.get(&base, "manifests/1.0").await.status(), 200);
    assert_eq!(oci.get(&other, "manifests/1.0").await.status(), 200);
    assert_eq!(oci.get(&base, "manifests/2.0").await.status(), 404);

    // The upstream moves `1.0` and publishes `2.0`: within the TTLs the
    // proxy still answers from its cache.
    let cfg2 = config("arm64");
    let manifest2 = image(&cfg2, &[&layer]);
    mock.put("library/base", "1.0", OCI_MANIFEST, &manifest2);
    mock.put("library/base", "2.0", OCI_MANIFEST, &manifest2);
    mock.put_blob(&cfg2);
    let resp = oci.get(&base, "manifests/1.0").await;
    assert_eq!(
        resp.headers()["docker-content-digest"],
        sha(&manifest).as_str()
    );
    assert_eq!(oci.get(&base, "manifests/2.0").await.status(), 404);

    let invalidate = format!("/admin/repositories/{proxy}/proxy-cache/invalidate");
    let resp = admin_post(&srv, &invalidate, json!({"package": "library/base"})).await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tags_expired"], 1, "{body}");

    let resp = oci.get(&base, "manifests/1.0").await;
    assert_eq!(
        resp.headers()["docker-content-digest"],
        sha(&manifest2).as_str()
    );
    assert_eq!(oci.get(&base, "manifests/2.0").await.status(), 200);

    // Without a package: every tag.
    let resp = admin_post(&srv, &invalidate, json!({})).await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["tags_expired"], 3, "{body}");
    let resp = admin_post(&srv, &invalidate, json!({"package": "Not A Name"})).await;
    assert_eq!(resp.status(), 400);
}

/// A server on a database of its own, so that waiting for a lock wait
/// (`common::wait_for_lock_wait`) never sees another test's.
async fn start_alone() -> TestServer {
    common::start_with(
        common::fresh_pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            ..Default::default()
        },
    )
    .await
}

/// The statement a cache invalidation updates the repository row with
/// (`repository_dao::touch_repository`), as `common::wait_for_lock_wait`
/// matches it.
const TOUCH_REPOSITORY: &str = "%UPDATE repository%greatest(now()%";

/// Create a docker proxy of `mock` that asks it about a tag on every pull.
async fn revalidating_proxy(srv: &TestServer, mock: &MockRegistry) -> (String, i64) {
    let proxy = repo_name("proxy");
    let created = create_repo(
        srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret",
            "metadata_ttl_seconds": 0
        }),
    )
    .await;
    (proxy, created["id"].as_i64().unwrap())
}

/// Start `POST …/proxy-cache/invalidate` and return its status, once it is
/// done.
fn invalidate_cache(
    srv: &TestServer,
    proxy: &str,
    body: Value,
) -> tokio::task::JoinHandle<reqwest::StatusCode> {
    let (u, p) = srv.admin_basic();
    let request = srv
        .client()
        .post(format!(
            "{}/admin/repositories/{proxy}/proxy-cache/invalidate",
            srv.base_url
        ))
        .basic_auth(u, Some(p))
        .json(&body);
    tokio::spawn(async move { request.send().await.unwrap().status() })
}

/// An administrator invalidates a proxy's cache while a pull caches the
/// manifest a tag moved to (#916). The pull holds the repository row and
/// then writes the tag; the invalidation wrote the tags and then the
/// repository row, so each waited for the other, Postgres aborted one, and
/// it answered 500. The invalidation takes the repository row first too.
#[tokio::test]
async fn an_invalidation_and_a_proxys_pull_wait_for_each_other_instead_of_deadlocking() {
    let srv = start_alone().await;
    let mock = MockRegistry::start().await;
    let (proxy, repo_id) = revalidating_proxy(&srv, &mock).await;
    let oci = Arc::new(admin_oci(&srv).await);
    for (image_name, body) in [
        ("library/named", json!({"package": "library/named"})),
        ("library/every", json!({})),
    ] {
        let name = format!("{proxy}/{image_name}");
        let old = image(&config("amd64"), &[b"old"]);
        mock.put(image_name, "1.0", OCI_MANIFEST, &old);
        assert_eq!(oci.get(&name, "manifests/1.0").await.status(), 200);
        let new = image(&config("arm64"), &[b"new"]);
        mock.put(image_name, "1.0", OCI_MANIFEST, &new);

        // The pull holds the repository row and stops at the image's lock.
        let mut blocker = srv.pool.begin().await.unwrap();
        forge_db::oci_dao::lock_image(&mut blocker, repo_id, image_name)
            .await
            .unwrap();
        let pull = tokio::spawn({
            let (oci, name) = (oci.clone(), name.clone());
            async move { oci.get(&name, "manifests/1.0").await }
        });
        common::wait_for_lock_wait(&srv.pool, &[IMAGE_LOCK]).await;
        // The invalidation starts meanwhile and waits for the repository.
        let invalidation = invalidate_cache(&srv, &proxy, body);
        common::wait_for_lock_wait(&srv.pool, &[TOUCH_REPOSITORY]).await;

        // The pull goes on to the tag; neither is aborted.
        blocker.rollback().await.unwrap();
        let pulled = pull.await.unwrap();
        let invalidated = invalidation.await.unwrap();
        assert_eq!((pulled.status().as_u16(), invalidated.as_u16()), (200, 200));
        assert_eq!(
            pulled.headers()["docker-content-digest"],
            sha(&new).as_str()
        );
        let expired: bool = sqlx::query_scalar(
            "SELECT checked_at = 'epoch' FROM oci_tag WHERE repository_id = $1 AND image = $2",
        )
        .bind(repo_id)
        .bind(image_name)
        .fetch_one(&srv.pool)
        .await
        .unwrap();
        assert!(expired, "{image_name}: the invalidation ran after the pull");
    }
}

/// Image retention on a proxy holds the repository row (its run's fence,
/// `retention_dao::lock_run_fence`) and then locks an image's manifests and
/// tags: with an invalidation, the same cycle as a pull's (#916).
#[tokio::test]
async fn an_invalidation_and_image_retention_wait_for_each_other_instead_of_deadlocking() {
    let srv = start_alone().await;
    let mock = MockRegistry::start().await;
    let (proxy, repo_id) = revalidating_proxy(&srv, &mock).await;
    let oci = admin_oci(&srv).await;
    let manifest = image(&config("amd64"), &[b"layer"]);
    for tag in ["1.0", "2.0"] {
        mock.put("library/base", tag, OCI_MANIFEST, &manifest);
        let resp = oci
            .get(
                &format!("{proxy}/library/base"),
                &format!("manifests/{tag}"),
            )
            .await;
        assert_eq!(resp.status(), 200);
    }
    for body in [json!({"package": "library/base"}), json!({})] {
        // A retention batch passed its fence...
        let mut retention = srv.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM repository WHERE id = $1 FOR SHARE")
            .bind(repo_id)
            .execute(&mut *retention)
            .await
            .unwrap();
        // ...when the invalidation starts and waits for the repository.
        let invalidation = invalidate_cache(&srv, &proxy, body);
        common::wait_for_lock_wait(&srv.pool, &[TOUCH_REPOSITORY]).await;
        // Retention goes on to the image; neither is aborted.
        let locked =
            forge_db::oci_dao::lock_image_for_retention(&mut retention, repo_id, "library/base")
                .await;
        let locked = locked.map(|(tags, manifests)| (tags.len(), manifests.len()));
        retention.commit().await.unwrap();
        let invalidated = invalidation.await.unwrap();
        assert_eq!(locked.expect("retention is not aborted"), (2, 1));
        assert_eq!(invalidated, 200);
    }
}

/// A repoint and a delete of a proxy hold the repository row and then purge
/// its tags and manifests (`oci_dao::purge_repository`): with an
/// invalidation, the same cycle again (#916).
#[tokio::test]
async fn an_invalidation_and_a_proxys_purge_wait_for_each_other_instead_of_deadlocking() {
    let srv = start_alone().await;
    let mock = MockRegistry::start().await;
    let (u, p) = srv.admin_basic();
    for (purge, purged, invalidated) in [("repoint", 200, 200), ("delete", 204, 404)] {
        let (proxy, repo_id) = revalidating_proxy(&srv, &mock).await;
        let manifest = image(&config("amd64"), &[b"layer"]);
        mock.put("library/base", "1.0", OCI_MANIFEST, &manifest);
        let resp = admin_oci(&srv)
            .await
            .get(&format!("{proxy}/library/base"), "manifests/1.0")
            .await;
        assert_eq!(resp.status(), 200);

        // The purge holds the repository row and stops before the tags, at
        // an upload session another transaction holds.
        sqlx::query(
            "INSERT INTO oci_upload (id, repository_id, image) \
             VALUES (gen_random_uuid(), $1, 'library/base')",
        )
        .bind(repo_id)
        .execute(&srv.pool)
        .await
        .unwrap();
        let mut blocker = srv.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM oci_upload WHERE repository_id = $1 FOR UPDATE")
            .bind(repo_id)
            .execute(&mut *blocker)
            .await
            .unwrap();
        let url = format!("{}/admin/repositories/{proxy}", srv.base_url);
        let request = match purge {
            "repoint" => srv
                .client()
                .put(url)
                .json(&json!({"remote_url": "http://127.0.0.1:9"})),
            _ => srv.client().delete(url),
        }
        .basic_auth(&u, Some(&p));
        let purging = tokio::spawn(async move { request.send().await.unwrap().status() });
        common::wait_for_lock_wait(&srv.pool, &["%DELETE FROM oci_upload WHERE%"]).await;
        // The invalidation starts meanwhile and waits for the repository.
        let invalidation = invalidate_cache(&srv, &proxy, json!({}));
        common::wait_for_lock_wait(&srv.pool, &[TOUCH_REPOSITORY]).await;

        // The purge goes on to the tags; neither is aborted.
        blocker.rollback().await.unwrap();
        let statuses = (
            purging.await.unwrap().as_u16(),
            invalidation.await.unwrap().as_u16(),
        );
        assert_eq!(statuses, (purged, invalidated), "{purge}");
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM oci_manifest WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&srv.pool)
                .await
                .unwrap();
        assert_eq!(left, 0, "{purge}");
    }
}

/// A proxy that caches a config completes the summaries of every manifest
/// naming it, in one statement that locks them in the order it finds them
/// (#916). Another writer of the image locks two of them in its own order (a
/// moved tag: the manifest it points at and then the one it leaves), and in
/// one of the two orders each waited for a manifest the other held. Both take
/// the image's lock first.
#[tokio::test]
async fn completing_an_images_summaries_waits_for_its_other_writers() {
    let srv = start_alone().await;
    let mock = MockRegistry::start().await;
    let (proxy, repo_id) = revalidating_proxy(&srv, &mock).await;
    let oci = Arc::new(admin_oci(&srv).await);
    // The first pull downloads the config, the second links what the proxy
    // has: both complete the summaries.
    let cfg = config("amd64");
    mock.put_blob(&cfg);
    for (image_name, order) in [("library/up", [0, 1]), ("library/down", [1, 0])] {
        let name = format!("{proxy}/{image_name}");
        let mut manifests = Vec::new();
        for tag in ["1.0", "2.0"] {
            let manifest = image(&cfg, &[tag.as_bytes()]);
            mock.put(image_name, tag, OCI_MANIFEST, &manifest);
            let resp = oci.get(&name, &format!("manifests/{tag}")).await;
            assert_eq!(resp.status(), 200);
            manifests.push(manifest_id(&srv, repo_id, image_name, &sha(&manifest)).await);
        }

        // The writer holds one of the manifests when the config is pulled.
        let lock = "SELECT 1 FROM oci_manifest WHERE id = $1 FOR UPDATE";
        let mut writer = srv.pool.begin().await.unwrap();
        forge_db::oci_dao::lock_image(&mut writer, repo_id, image_name)
            .await
            .unwrap();
        sqlx::query(lock)
            .bind(manifests[order[0]])
            .execute(&mut *writer)
            .await
            .unwrap();
        let pull = tokio::spawn({
            let (oci, path) = (oci.clone(), format!("blobs/{}", sha(&cfg)));
            async move { oci.get(&name, &path).await.status() }
        });
        common::wait_for_lock_wait(
            &srv.pool,
            &[IMAGE_LOCK, "%UPDATE oci_manifest%config_digest%"],
        )
        .await;
        // It goes on to the other; neither is aborted.
        sqlx::query(lock)
            .bind(manifests[order[1]])
            .execute(&mut *writer)
            .await
            .expect("the image's writer is not aborted");
        writer.commit().await.unwrap();
        assert_eq!(pull.await.unwrap(), 200);
        let completed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oci_manifest \
             WHERE id = ANY($1) AND summary->>'platform' = 'linux/amd64'",
        )
        .bind(&manifests)
        .fetch_one(&srv.pool)
        .await
        .unwrap();
        assert_eq!(completed, 2, "{image_name}: both summaries are complete");
    }
}

#[tokio::test]
async fn a_proxy_links_only_blobs_its_own_upstream_served() {
    let srv = common::start().await;
    let oci = admin_oci(&srv).await;

    // A private image in a hosted repository.
    let hosted = repo_name("private");
    create_repo(
        &srv,
        json!({"name": hosted, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let secret = b"private layer bytes".to_vec();
    oci.push_image(&format!("{hosted}/team/app"), "1", "amd64", &secret)
        .await;

    let mock = MockRegistry::start().await;
    let shared = b"layer shared upstream".to_vec();
    mock.put_blob(&shared);
    let proxy = repo_name("proxy");
    create_repo(
        &srv,
        json!({
            "name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
            "upstream_username": "upstream", "upstream_password": "secret"
        }),
    )
    .await;

    // An upstream that claims every blob gets nothing Forge holds for
    // another repository: the blob is fetched (and is not there).
    mock.lie_on_head.store(true, Ordering::SeqCst);
    let resp = oci
        .get(&format!("{proxy}/x"), &format!("blobs/{}", sha(&secret)))
        .await;
    assert_eq!(resp.status(), 404);
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oci_blob_link l JOIN repository r ON r.id = l.repository_id \
         WHERE r.name = $1",
    )
    .bind(&proxy)
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert_eq!(linked, 0, "nothing linked into the proxy");
    mock.lie_on_head.store(false, Ordering::SeqCst);

    // A layer this proxy already fetched is linked into another of its
    // images without a second download.
    let path = format!("blobs/{}", sha(&shared));
    let resp = oci.get(&format!("{proxy}/library/a"), &path).await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), shared.as_slice());
    let gets = mock.blob_gets.load(Ordering::SeqCst);
    let resp = oci.get(&format!("{proxy}/library/b"), &path).await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), shared.as_slice());
    assert_eq!(
        mock.blob_gets.load(Ordering::SeqCst),
        gets,
        "linked, not fetched"
    );
}

#[tokio::test]
async fn group_guard_keeps_reserved_namespaces_off_proxies() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let cfg = config("amd64");
    let manifest = image(&cfg, &[b"public"]);
    for name in ["acme/app", "public/app"] {
        mock.put(name, "1", OCI_MANIFEST, &manifest);
    }
    mock.put_blob(&cfg);
    mock.put_blob(b"public");

    let hosted = repo_name("dock");
    let proxy = repo_name("proxy");
    let group = repo_name("group");
    create_repo(
        &srv,
        json!({"name": hosted, "kind": "hosted", "format": "docker"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
               "upstream_username": "upstream", "upstream_password": "secret"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker", "reserved_prefixes": ["acme/"]}),
    )
    .await;
    for (member, priority) in [(&hosted, 10), (&proxy, 5)] {
        admin_post(
            &srv,
            &format!("/admin/repositories/{group}/members"),
            json!({"member": member, "priority": priority}),
        )
        .await;
    }
    let oci = admin_oci(&srv).await;
    // A reserved namespace is never served by the proxy member.
    assert_eq!(
        oci.get(&format!("{group}/acme/app"), "manifests/1")
            .await
            .status(),
        404
    );
    assert_eq!(
        oci.get(&format!("{group}/public/app"), "manifests/1")
            .await
            .status(),
        200
    );
    // prefer_hosted: once a hosted member has an image, the proxy is not asked.
    let ours = oci
        .push_image(&format!("{hosted}/public/app"), "2", "amd64", b"ours")
        .await;
    assert_eq!(
        oci.get(&format!("{group}/public/app"), "manifests/1")
            .await
            .status(),
        404
    );
    let resp = oci.get(&format!("{group}/public/app"), "manifests/2").await;
    assert_eq!(resp.headers()["docker-content-digest"], ours.as_str());

    // The guard holds for a caller who cannot read the hosted member: it gets
    // nothing, never the proxy's image of the same name.
    let (user, token, uid) = user_with_token(&srv).await;
    grant(&srv, uid, &group, "read").await;
    grant(&srv, uid, &proxy, "read").await;
    let dev = Oci::new(&srv, Some((user, token)));
    assert_eq!(
        dev.get(&format!("{group}/public/app"), "manifests/1")
            .await
            .status(),
        404
    );
    mock.put("other/app", "1", OCI_MANIFEST, &manifest);
    assert_eq!(
        dev.get(&format!("{group}/other/app"), "manifests/1")
            .await
            .status(),
        200,
        "what no owner has still comes from the proxy"
    );
}

/// #241: a group's browse lists what a pull through it serves. Its guard
/// keeps a proxy's image under a reserved prefix, or of a name a hosted
/// member has, out of the listing and the image page, and a tag a higher
/// priority member also has badges that member's manifest only.
#[tokio::test]
async fn group_browse_lists_what_its_pulls_serve() {
    let srv = common::start().await;
    let mock = MockRegistry::start().await;
    let cfg = config("amd64");
    let upstream = image(&cfg, &[b"public"]);
    for name in ["acme/app", "public/app", "other/app"] {
        mock.put(name, "1", OCI_MANIFEST, &upstream);
    }
    mock.put_blob(&cfg);
    mock.put_blob(b"public");

    let hosted = repo_name("dock");
    let proxy = repo_name("proxy");
    let guarded = repo_name("group");
    let union = repo_name("union");
    create_repo(
        &srv,
        json!({"name": hosted, "kind": "hosted", "format": "docker"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": proxy, "kind": "proxy", "format": "docker", "remote_url": mock.base(),
               "upstream_username": "upstream", "upstream_password": "secret"}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": guarded, "kind": "group", "format": "docker", "reserved_prefixes": ["acme/"]}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": union, "kind": "group", "format": "docker", "prefer_hosted": false}),
    )
    .await;
    for group in [&guarded, &union] {
        for (member, priority) in [(&hosted, 10), (&proxy, 5)] {
            admin_post(
                &srv,
                &format!("/admin/repositories/{group}/members"),
                json!({"member": member, "priority": priority}),
            )
            .await;
        }
    }
    let oci = admin_oci(&srv).await;
    // Pulls straight through the proxy cache all three, the squatted
    // `acme/app` included; `public/app` is also pushed to the hosted member.
    for name in ["acme/app", "public/app", "other/app"] {
        let resp = oci.get(&format!("{proxy}/{name}"), "manifests/1").await;
        assert_eq!(resp.status(), 200, "{name}");
    }
    let ours_1 = oci
        .push_image(&format!("{hosted}/public/app"), "1", "amd64", b"ours 1")
        .await;
    let ours_2 = oci
        .push_image(&format!("{hosted}/public/app"), "2", "amd64", b"ours 2")
        .await;

    let session = srv
        .login(srv.admin_user.as_deref().unwrap(), "adminpw")
        .await;
    let browse = |path: String| {
        let (srv, session) = (&srv, &session);
        async move {
            session
                .apply(srv.client().get(format!("{}{path}", srv.base_url)))
                .send()
                .await
                .unwrap()
        }
    };
    let listed = |body: Value| -> Vec<(String, i64)> {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["image"].as_str().unwrap().to_string(),
                    i["tag_count"].as_i64().unwrap(),
                )
            })
            .collect()
    };
    let tags = |body: &Value| -> Vec<(String, String)> {
        body["tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["tag"].as_str().unwrap().to_string(),
                    t["digest"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    let pair = |tag: &str, digest: &str| (tag.to_string(), digest.to_string());

    // The proxy holds all three.
    let body: Value = browse(format!("/browse/images?repo={proxy}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(body["total"], 3, "{body}");

    // The guarded group: no `acme/app`, and `public/app` is the hosted one.
    let body: Value = browse(format!("/browse/images?repo={guarded}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        listed(body),
        [("other/app".to_string(), 1), ("public/app".to_string(), 2)]
    );
    assert_eq!(
        browse(format!("/browse/images/{guarded}/acme/app"))
            .await
            .status(),
        404
    );
    let detail: Value = browse(format!("/browse/images/{guarded}/public/app"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        tags(&detail),
        [pair("1", &ours_1), pair("2", &ours_2)],
        "{detail}"
    );
    let manifests = detail["manifests"].as_array().unwrap();
    assert_eq!(manifests.len(), 2, "{detail}");
    assert!(manifests.iter().all(|m| m["source"] == hosted.as_str()));
    let detail: Value = browse(format!("/browse/images/{guarded}/other/app"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(tags(&detail), [pair("1", &sha(&upstream))]);
    assert_eq!(detail["manifests"][0]["source"], proxy.as_str());

    // Without the guard, both members serve: tag `1` is the hosted
    // member's, and the proxy's manifest no longer wears it.
    let body: Value = browse(format!("/browse/images?repo={union}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(body["total"], 3, "{body}");
    let detail: Value = browse(format!("/browse/images/{union}/public/app"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(tags(&detail), [pair("1", &ours_1), pair("2", &ours_2)]);
    let badges: HashMap<&str, Vec<&str>> = detail["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["digest"].as_str().unwrap(),
                m["tags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t.as_str().unwrap())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(badges[ours_1.as_str()], ["1"]);
    assert_eq!(
        badges[sha(&upstream).as_str()],
        Vec::<&str>::new(),
        "{detail}"
    );

    // A reader of the group and the proxy, not of the hosted member: still
    // no proxy image a hosted member has, nor a reserved one.
    let (user, token, uid) = user_with_token(&srv).await;
    grant(&srv, uid, &guarded, "read").await;
    grant(&srv, uid, &proxy, "read").await;
    let reader: Value = srv
        .client()
        .get(format!("{}/browse/images?repo={guarded}", srv.base_url))
        .basic_auth(user, Some(token))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed(reader), [("other/app".to_string(), 1)]);
}

/// An image a selector of the caller's grant hides is not found (#703): a
/// read of it answers 404 `NAME_UNKNOWN` on every endpoint, as a name that
/// does not exist, where it answered 403, while a push outside the
/// selector is still refused (403), and a caller who may not read the
/// repository at all is refused as before.
#[tokio::test]
async fn an_image_a_selector_hides_is_not_found() {
    let srv = common::start().await;
    let repo = repo_name("sel");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let admin = admin_oci(&srv).await;
    let digest = admin
        .push_image(&format!("{repo}/secret/app"), "1", "amd64", b"secret layer")
        .await;
    admin
        .push_image(&format!("{repo}/public/app"), "1", "amd64", b"public layer")
        .await;
    let selector = srv.create_selector(&["public/*"]).await;
    let caller = srv.caller().await;
    srv.grant_role(caller.id, &[(&repo, "write", Some(selector))])
        .await;
    let oci = Oci::new(&srv, Some((caller.username.clone(), caller.token.clone())));

    let hidden = format!("{repo}/secret/app");
    for path in [
        "manifests/1".to_string(),
        format!("manifests/{digest}"),
        format!("blobs/{}", sha(b"secret layer")),
        "tags/list".to_string(),
        format!("referrers/{digest}"),
    ] {
        let resp = oci.get(&hidden, &path).await;
        assert_eq!(resp.status(), 404, "{path}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["errors"][0]["code"], "NAME_UNKNOWN", "{path}: {body}");
        assert_eq!(oci.head(&hidden, &path).await.status(), 404, "HEAD {path}");
    }
    assert_eq!(
        oci.get(&format!("{repo}/public/app"), "manifests/1")
            .await
            .status(),
        200
    );
    // No push outside the selector, and no delete of what it hides.
    let resp = oci
        .request(
            Method::POST,
            &format!("/v2/{repo}/secret/new/blobs/uploads/"),
            "pull,push",
            &format!("{repo}/secret/new"),
        )
        .await
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = oci.delete(&hidden, &format!("manifests/{digest}")).await;
    assert!(
        resp.status() == 401 || resp.status() == 403,
        "{}",
        resp.status()
    );

    // Who may not read the repository is refused, not told it is absent.
    let stranger = srv.caller().await;
    let oci = Oci::new(&srv, Some((stranger.username, stranger.token)));
    assert_eq!(oci.get(&hidden, "manifests/1").await.status(), 403);
}

/// A request that sent no credential of its own is challenged for an image
/// a selector hides (#787), as in 2.1: containerd, and so a Kubernetes pull
/// with an imagePullSecret, sends its credentials only after a 401, and the
/// image may be theirs to pull. Here the anonymous role and a trusted-header
/// account read the repository through a selector that hides `secret/app`,
/// which Alice may pull. A request with a registry token, an anonymous one
/// included, still finds no such image (#703).
#[tokio::test]
async fn a_hidden_image_challenges_a_request_without_credentials() {
    const SECRET: &str = "the-proxys-secret-0123456789abcdef";
    let srv = common::start_with(
        common::fresh_pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            auth_extra: Some(r#"trusted_proxy_cidrs = ["127.0.0.1"]"#.into()),
            server_extra: Some(r#"allowed_hosts = ["127.0.0.1"]"#.into()),
            ..Default::default()
        },
    )
    .await;
    srv.set_auth_settings(json!({"anonymous_mode": "all"}))
        .await;
    let (u, p) = srv.admin_basic();
    let admin_send = |method: Method, path: &str, body: Value| {
        srv.client()
            .request(method, format!("{}{path}", srv.base_url))
            .basic_auth(&u, Some(&p))
            .json(&body)
            .send()
    };

    let repo = repo_name("sel");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let admin = admin_oci(&srv).await;
    admin
        .push_image(&format!("{repo}/secret/app"), "1", "amd64", b"secret layer")
        .await;
    admin
        .push_image(&format!("{repo}/public/app"), "1", "amd64", b"public layer")
        .await;
    let selector = srv.create_selector(&["public/*"]).await;

    // The anonymous role reads `public/*` of the repository.
    let anonymous = forge_db::authz_dao::role_id_by_name(&srv.pool, "anonymous")
        .await
        .unwrap()
        .expect("anonymous role seeded");
    let resp = admin_send(
        Method::PUT,
        &format!("/admin/roles/{anonymous}/grants"),
        json!({"repository": repo, "level": "read", "selector_id": selector}),
    )
    .await
    .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());

    // So does an account a trusted-header realm names.
    let n = unique();
    let (user_header, secret_header) = (format!("X-User-{n}"), format!("X-Proxy-Secret-{n}"));
    let realm = format!("proxy-{n}");
    let resp = admin_send(
        Method::POST,
        "/admin/realms",
        json!({
            "kind": "trusted_header",
            "name": realm,
            "config": {
                "username_header": user_header,
                "secret_header": secret_header,
                "secret": SECRET,
                "auto_provision": false,
            },
        }),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let office = format!("office{n}@example.com");
    let resp = admin_send(
        Method::POST,
        "/admin/users",
        json!({"username": office, "realm": realm, "role": "roles_only"}),
    )
    .await
    .unwrap();
    let body: Value = resp.json().await.unwrap();
    let office_id = body["id"].as_i64().expect("account created");
    srv.grant_role(office_id, &[(&repo, "read", Some(selector))])
        .await;

    // Alice may pull every image of the repository.
    let alice = srv.caller().await;
    srv.grant_role(alice.id, &[(&repo, "read", None)]).await;

    let hidden = format!("{repo}/secret/app");
    let url = format!("{}/v2/{hidden}/manifests/1", srv.base_url);
    for (who, headers) in [
        ("anonymous", vec![]),
        (
            "the trusted-header account",
            vec![
                (secret_header.as_str(), SECRET),
                (user_header.as_str(), office.as_str()),
            ],
        ),
    ] {
        for method in [Method::GET, Method::HEAD] {
            let mut req = srv.client().request(method.clone(), &url);
            for (name, value) in &headers {
                req = req.header(*name, *value);
            }
            let resp = req.send().await.unwrap();
            assert_eq!(resp.status(), 401, "{who}: {method} of a hidden image");
            let challenge = resp.headers()[WWW_AUTHENTICATE].to_str().unwrap();
            assert!(challenge.starts_with("Bearer realm="), "{who}: {challenge}");
            assert!(
                challenge.contains(&format!("scope=\"repository:{hidden}:pull\"")),
                "{who}: {challenge}"
            );
        }
        // What the selector shows is served as before.
        let mut req = srv
            .client()
            .get(format!("{}/v2/{repo}/public/app/manifests/1", srv.base_url));
        for (name, value) in &headers {
            req = req.header(*name, *value);
        }
        assert_eq!(req.send().await.unwrap().status(), 200, "{who}: public/app");
    }

    // With the anonymous token a credential-less client then gets, the
    // hidden image is not found.
    let resp = Oci::new(&srv, None).get(&hidden, "manifests/1").await;
    assert_eq!(resp.status(), 404);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["errors"][0]["code"], "NAME_UNKNOWN", "{body}");

    // With Alice's credentials, sent after the challenge, the pull works.
    let resp = Oci::new(&srv, Some((alice.username, alice.token)))
        .get(&hidden, "manifests/1")
        .await;
    assert_eq!(resp.status(), 200);
}

/// A group shows a caller what it could pull from its members directly, no
/// more (#648): with a member it may not read, a selector on the group's
/// grant or one on a member's, a hidden image's manifests, blobs, tags and
/// referrers answer as an image of a name like it that does not exist
/// (404; a selector of the group's own grant answers so too, #703, and a
/// readable name's referrers of an unknown subject are an empty index), and
/// the browse API's image list (its count too), image page and chart page
/// leave it out.
#[tokio::test]
async fn groups_show_a_caller_only_the_images_it_may_read() {
    let srv = common::start().await;
    let (a, b, group) = (repo_name("va"), repo_name("vb"), repo_name("vg"));
    for repo in [&a, &b] {
        create_repo(
            &srv,
            json!({"name": repo, "kind": "hosted", "format": "docker"}),
        )
        .await;
    }
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker"}),
    )
    .await;
    for (member, priority) in [(&a, 10), (&b, 5)] {
        let resp = admin_post(
            &srv,
            &format!("/admin/repositories/{group}/members"),
            json!({"member": member, "priority": priority}),
        )
        .await;
        assert_eq!(resp.status(), 201);
    }
    // Indexed like `GroupCaller::sees`: a chart each, signed.
    let images = ["public/a", "secret/a", "public/b", "secret/b"];
    let oci = admin_oci(&srv).await;
    let mut pushed = Vec::new();
    for (i, image) in images.iter().enumerate() {
        let name = format!("{}/{image}", if i < 2 { &a } else { &b });
        let (config, archive, manifest) = helm_chart(&image.replace('/', "-"), "1.0.0");
        oci.push_blob(&name, &config).await;
        oci.push_blob(&name, &archive).await;
        let resp = oci
            .put_manifest(&name, "1.0.0", OCI_MANIFEST, &manifest)
            .await;
        assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
        let digest = sha(&manifest);
        let signature = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
            "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": sha(b"{}"), "size": 2},
            "layers": [],
            "subject": {"mediaType": OCI_MANIFEST, "digest": digest, "size": manifest.len()},
        })
        .to_string()
        .into_bytes();
        let resp = oci
            .put_manifest(&name, &sha(&signature), OCI_MANIFEST, &signature)
            .await;
        assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
        pushed.push((digest, sha(&archive)));
    }

    for common::GroupCaller {
        label,
        caller,
        sees,
    } in srv.group_callers(&group, &a, &b, &["public/*"]).await
    {
        let oci = Oci::new(&srv, Some((caller.username.clone(), caller.token.clone())));
        let browse = |path: String| {
            caller
                .apply(srv.client().get(format!("{}{path}", srv.base_url)))
                .send()
        };
        let mut visible = Vec::new();
        for (i, image) in images.iter().enumerate() {
            let name = format!("{group}/{image}");
            // An image of the same directory that does not exist.
            let absent = format!("{group}/{}/none", image.split('/').next().unwrap());
            let (digest, archive) = &pushed[i];
            for path in [
                "manifests/1.0.0".to_string(),
                format!("manifests/{digest}"),
                format!("blobs/{archive}"),
                "tags/list".to_string(),
                format!("referrers/{digest}"),
            ] {
                let resp = oci.get(&name, &path).await;
                let (status, body) = (resp.status(), resp.text().await.unwrap());
                if sees[i] {
                    assert_eq!(status, 200, "{label}: {name} {path}");
                    continue;
                }
                let resp = oci.get(&absent, &path).await;
                let (expected, absent_body) = (resp.status(), resp.text().await.unwrap());
                // Referrers of an unknown subject are an empty index.
                assert!(
                    expected == 404 || path.starts_with("referrers/"),
                    "{label}: {absent} {path}: {expected}"
                );
                assert_eq!(status, expected, "{label}: {name} {path}: {body}");
                assert_eq!(
                    body.replace(image, "<image>"),
                    absent_body.replace(&absent[group.len() + 1..], "<image>"),
                    "{label}: {path}"
                );
            }
            let expected = if sees[i] { 200 } else { 404 };
            for path in [
                format!("/browse/images/{group}/{image}"),
                format!("/browse/chart?repo={group}&image={image}&digest={digest}"),
            ] {
                let resp = browse(path.clone()).await.unwrap();
                assert_eq!(resp.status(), expected, "{label}: {path}");
            }
            if sees[i] {
                visible.push(image.to_string());
            }
        }
        visible.sort_unstable();
        let listed: Value = browse(format!("/browse/images?repo={group}"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let names: Vec<String> = listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["image"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, visible, "{label}: {listed}");
        assert_eq!(listed["total"], visible.len(), "{label}: {listed}");
    }
}

// ── Admin API ───────────────────────────────────────────────────────────────

/// A name is one repository's: its own or an additional one, of any format.
#[tokio::test]
async fn an_additional_name_belongs_to_one_repository() {
    let srv = common::start().await;
    let a = repo_name("dock");
    let b = repo_name("dock");
    let nuget = repo_name("nuget");
    let short = repo_name("registry");
    let docker = |name: &str, additional: Value| {
        json!({
            "name": name, "kind": "hosted", "format": "docker", "additional_names": additional,
        })
    };
    let put = |name: &str, body: Value| {
        let path = format!("/admin/repositories/{name}");
        let srv = &srv;
        async move {
            let resp = admin_put(srv, &path, body).await;
            let status = resp.status().as_u16();
            (status, resp.text().await.unwrap())
        }
    };
    create_repo(&srv, json!({"name": nuget, "kind": "hosted"})).await;
    // Repeated names and the repository's own are left out.
    let created = create_repo(&srv, docker(&a, json!([short, short, a]))).await;
    assert_eq!(created["additional_names"], json!([short]));

    // Taken: another repository's additional name, or its own name, also one
    // of another format.
    for name in [&short, &a, &nuget] {
        let resp = admin_post(&srv, "/admin/repositories", docker(&b, json!([name]))).await;
        assert_eq!(resp.status(), 409, "{name}");
    }
    // Nor may a repository be created or renamed to an additional name.
    for body in [
        json!({"name": short, "kind": "hosted"}),
        docker(&short, json!([])),
    ] {
        let resp = admin_post(&srv, "/admin/repositories", body).await;
        assert_eq!(resp.status(), 409);
        let message = resp.text().await.unwrap();
        assert!(
            message.contains(&short) && message.contains(&a),
            "{message}"
        );
    }
    let (status, message) = put(&nuget, json!({"name": short})).await;
    assert_eq!(status, 409, "{message}");
    let created = create_repo(&srv, docker(&b, json!([]))).await;
    assert_eq!(created["additional_names"], json!([]));
    let (status, message) = put(&b, json!({"additional_names": [short]})).await;
    assert_eq!(status, 409, "{message}");

    // Refused: names no image name can start with, too many of them, and
    // other formats.
    let many: Vec<String> = (0..21).map(|i| format!("n{i}")).collect();
    for names in [
        json!(["Registry"]),
        json!(["a/b"]),
        json!([""]),
        json!(["-a"]),
        json!(["new"]),
        json!(many),
    ] {
        let (status, message) = put(&b, json!({"additional_names": names})).await;
        assert_eq!(status, 400, "{names}: {message}");
        assert!(message.contains("additional_names"), "{names}: {message}");
    }
    let (status, message) = put(&nuget, json!({"additional_names": ["x"]})).await;
    assert_eq!(status, 400, "{message}");

    // An update that leaves the list out keeps it.
    let (status, body) = put(&a, json!({"anonymous_read": true})).await;
    assert_eq!(status, 200, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["additional_names"], json!([short]));
    // A rename to an additional name takes it off the list, and the old name
    // can stay as an additional one.
    let (status, body) = put(&a, json!({"name": short, "additional_names": [short, a]})).await;
    assert_eq!(status, 200, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["name"], json!(short));
    assert_eq!(body["additional_names"], json!([a]));
    let (status, body) = put(&short, json!({"name": a})).await;
    assert_eq!(status, 200, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["additional_names"], json!([]));
    // The name given up is free.
    let (status, body) = put(&b, json!({"additional_names": [short]})).await;
    assert_eq!(status, 200, "{body}");
}

/// Repositories created at the same time never share a name.
#[tokio::test]
async fn concurrent_creates_share_no_additional_name() {
    let srv = common::start().await;
    let short = repo_name("registry");
    // All but one have the name as an additional one, the last as its own.
    let mut bodies: Vec<Value> = (0..5)
        .map(|_| {
            json!({
                "name": repo_name("dock"), "kind": "hosted", "format": "docker",
                "additional_names": [short],
            })
        })
        .collect();
    bodies.push(json!({"name": short, "kind": "hosted", "format": "docker"}));
    let created = futures_util::future::join_all(
        bodies
            .into_iter()
            .map(|body| admin_post(&srv, "/admin/repositories", body)),
    )
    .await;
    let mut statuses: Vec<u16> = created.iter().map(|r| r.status().as_u16()).collect();
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 409, 409, 409, 409, 409]);
}

#[tokio::test]
async fn admin_validates_docker_repositories() {
    let srv = common::start().await;
    let bad = |body: Value| {
        let srv = &srv;
        async move { admin_post(srv, "/admin/repositories", body).await.status() }
    };
    let n = format!("{}x{}", std::process::id(), unique());
    assert_eq!(
        bad(json!({"name": format!("Upper{n}"), "kind": "hosted", "format": "docker"})).await,
        400
    );
    assert_eq!(
        bad(json!({"name": format!("x{n}"), "kind": "hosted", "format": "pypi"})).await,
        400
    );
    assert_eq!(
        bad(json!({"name": format!("nu{n}"), "kind": "hosted", "immutable_tags": true})).await,
        400
    );
    assert_eq!(bad(json!({"name": format!("p{n}"), "kind": "proxy", "format": "docker", "remote_url": "https://ghcr.io", "immutable_tags": true})).await, 400);
    assert_eq!(
        bad(json!({"name": format!("nu{n}"), "kind": "hosted", "mutable_tags": ["10.*"]})).await,
        400
    );
    assert_eq!(bad(json!({"name": format!("p{n}"), "kind": "proxy", "format": "docker", "remote_url": "https://ghcr.io", "mutable_tags": ["10.*"]})).await, 400);
    assert_eq!(bad(json!({"name": format!("h{n}"), "kind": "hosted", "format": "docker", "immutable_tags": true, "mutable_tags": ["team/*"]})).await, 400);
    assert_eq!(bad(json!({"name": format!("h{n}"), "kind": "hosted", "format": "docker", "host": "no_dots"})).await, 400);
    assert_eq!(bad(json!({"name": format!("h{n}"), "kind": "hosted", "format": "docker", "allow_redeploy": true})).await, 400);
    assert_eq!(bad(json!({"name": format!("g{n}"), "kind": "group", "format": "docker", "writable_member": "does-not-exist"})).await, 400);

    // A host serves one repository.
    let host = format!("d{n}.example.com");
    create_repo(
        &srv,
        json!({"name": format!("a{n}"), "kind": "hosted", "format": "docker", "host": host}),
    )
    .await;
    let resp = admin_post(&srv, "/admin/repositories", json!({"name": format!("b{n}"), "kind": "hosted", "format": "docker", "host": host.to_uppercase()})).await;
    assert_eq!(resp.status(), 409);

    // A docker repository is not a NuGet feed.
    let resp = srv
        .client()
        .get(format!("{}/repository/a{n}/index.json", srv.base_url))
        .basic_auth(
            srv.admin_user.clone().unwrap(),
            Some(srv.admin_scoped_token.clone().unwrap()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    // Nor another format's repository: docker has its own mount.
    let resp = srv
        .client()
        .get(format!("{}/repository/a{n}/index.yaml", srv.base_url))
        .basic_auth(
            srv.admin_user.clone().unwrap(),
            Some(srv.admin_scoped_token.clone().unwrap()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // The admin API lists docker as a built-in format with all three kinds.
    let (u, p) = srv.admin_basic();
    let formats: Value = srv
        .client()
        .get(format!("{}/admin/formats", srv.base_url))
        .basic_auth(&u, Some(&p))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let docker = formats
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "docker")
        .expect("docker is listed");
    assert!(docker.get("builtin").is_none(), "{docker}");
    assert_eq!(docker["kinds"], json!(["hosted", "proxy", "group"]));
    assert!(docker.get("mount").is_none());

    // A hosted repository with images is not deleted; a proxy is purged.
    let repo = format!("a{n}");
    let oci = admin_oci(&srv).await;
    oci.push_image(&format!("{repo}/app"), "1", "amd64", b"kept")
        .await;
    let resp = srv
        .client()
        .delete(format!("{}/admin/repositories/{repo}", srv.base_url))
        .basic_auth(&u, Some(&p))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
}

// ── GC and retention ────────────────────────────────────────────────────────

async fn ref_count(srv: &TestServer, digest: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT ref_count FROM blob WHERE sha256 = $1")
        .bind(digest.trim_start_matches("sha256:"))
        .fetch_optional(&srv.pool)
        .await
        .unwrap()
}

/// A client confirming a blob it is about to name in a manifest records the
/// use of its link, so the sweeper does not release it first (#218): a push
/// of a blob the image already has, a mount of it, and a `HEAD` of it with a
/// push token, recorded every tenth of `docker.unreferenced_blob_ttl_seconds`
/// (six minutes for the smallest TTL, an hour) instead of hourly. A pull
/// records nothing (#576).
#[tokio::test]
async fn confirming_a_blob_records_the_use_of_its_link() {
    let srv = common::start_with(
        common::pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            extra_toml: Some("[docker]\nunreferenced_blob_ttl_seconds = 3600\n".into()),
            ..Default::default()
        },
    )
    .await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    let layer = format!("confirmed layer {}", unique()).into_bytes();
    let digest = oci.push_blob(&name, &layer).await;
    let unused_for = |minutes: i32| {
        let pool = srv.pool.clone();
        let digest = digest.clone();
        async move {
            sqlx::query(
                "UPDATE oci_blob_link SET last_used_at = now() - make_interval(mins => $1) \
                 WHERE repository_id = $2 AND digest = $3",
            )
            .bind(minutes)
            .bind(repo_id)
            .bind(digest)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let used_recently = || {
        let pool = srv.pool.clone();
        let digest = digest.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT last_used_at > now() - interval '1 minute' FROM oci_blob_link \
                 WHERE repository_id = $1 AND digest = $2",
            )
            .bind(repo_id)
            .bind(digest)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    unused_for(59).await;
    oci.push_blob(&name, &layer).await;
    assert!(used_recently().await, "pushed again");

    unused_for(59).await;
    let resp = oci
        .request(
            Method::POST,
            &format!("/v2/{name}/blobs/uploads/"),
            "pull,push",
            &name,
        )
        .await
        .query(&[("mount", &digest)])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    assert!(used_recently().await, "mounted");

    unused_for(7).await;
    let blob = format!("blobs/{digest}");
    assert_eq!(oci.head(&name, &blob).await.status(), 200);
    assert_eq!(oci.get(&name, &blob).await.status(), 200);
    assert!(
        !used_recently().await,
        "a pull token's HEAD and GET are no push in progress"
    );
    assert_eq!(oci.head_to_push(&name, &blob).await.status(), 200);
    assert!(
        used_recently().await,
        "a pusher's HEAD after a tenth of the TTL"
    );

    unused_for(2).await;
    assert_eq!(oci.head_to_push(&name, &blob).await.status(), 200);
    assert!(!used_recently().await, "not recorded on every request");

    // Through a group, a push lands in its writable member: a pusher's HEAD
    // there confirms the member's link.
    let group = repo_name("group");
    create_repo(
        &srv,
        json!({"name": group, "kind": "group", "format": "docker", "writable_member": repo}),
    )
    .await;
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{group}/members"),
        json!({"member": repo, "priority": 1}),
    )
    .await;
    assert_eq!(resp.status(), 201);
    let via = format!("{group}/app");
    unused_for(7).await;
    assert_eq!(oci.head(&via, &blob).await.status(), 200);
    assert!(!used_recently().await, "a pull through the group");
    assert_eq!(oci.head_to_push(&via, &blob).await.status(), 200);
    assert!(used_recently().await, "a pusher's HEAD through the group");
}

/// The blobs of a deleted manifest stay linked for the grace period an
/// upload needs, and no longer: fetching them does not start it again, so a
/// reader who knows a layer's digest cannot keep it pullable (#576). A blob
/// another manifest of the image names, and a push in progress, are left
/// alone.
#[tokio::test]
async fn fetching_the_blobs_of_a_deleted_image_does_not_keep_them() {
    // The sweep releases every unreferenced link of the database that is old
    // enough, so this test has one of its own.
    let srv = common::start_with(
        common::fresh_pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            extra_toml: Some("[docker]\nunreferenced_blob_ttl_seconds = 3600\n".into()),
            ..Default::default()
        },
    )
    .await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let (user, secret, user_id) = user_with_token(&srv).await;
    grant(&srv, user_id, &repo, "read").await;
    let reader = Oci::new(&srv, Some((user, secret)));
    let (user, secret, user_id) = user_with_token(&srv).await;
    grant(&srv, user_id, &repo, "write").await;
    let writer = Oci::new(&srv, Some((user, secret)));

    // Two manifests share a layer; each has a layer and a config of its own.
    let name = format!("{repo}/app");
    let shared = format!("shared layer {}", unique()).into_bytes();
    let secret_layer = format!("layer with a secret {}", unique()).into_bytes();
    let (leaked_cfg, kept_cfg) = (config("amd64"), config("arm64"));
    for blob in [&shared, &secret_layer, &leaked_cfg, &kept_cfg] {
        oci.push_blob(&name, blob).await;
    }
    let leaked = image(&leaked_cfg, &[&shared, &secret_layer]);
    let kept = image(&kept_cfg, &[&shared]);
    for (tag, manifest) in [("leaked", &leaked), ("kept", &kept)] {
        let resp = oci.put_manifest(&name, tag, OCI_MANIFEST, manifest).await;
        assert_eq!(resp.status(), 201);
    }
    // A push in progress: a layer whose manifest is still to come, and the
    // shared layer mounted into another image.
    let pending = format!("pending layer {}", unique()).into_bytes();
    writer.push_blob(&name, &pending).await;
    let other = format!("{repo}/other");
    let token = writer
        .token(&[
            format!("repository:{other}:pull,push"),
            format!("repository:{name}:pull"),
        ])
        .await;
    let resp = writer
        .client
        .post(format!("{}/v2/{other}/blobs/uploads/", writer.base))
        .bearer_auth(token)
        .query(&[("mount", sha(&shared).as_str()), ("from", name.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "mounted");

    // Time passes for every link of the database.
    let pass = |minutes: i32| {
        let pool = srv.pool.clone();
        async move {
            sqlx::query(
                "UPDATE oci_blob_link SET last_used_at = last_used_at - make_interval(mins => $1)",
            )
            .bind(minutes)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let sweep = || {
        forge_server::images::gc::sweep_once(
            &srv.pool,
            chrono::Duration::hours(1),
            chrono::Duration::hours(1),
            chrono::Duration::zero(),
        )
    };
    let blob = |bytes: &[u8]| format!("blobs/{}", sha(bytes));
    // The image was pushed long ago.
    pass(600).await;

    assert_eq!(
        oci.delete(&name, &format!("manifests/{}", sha(&leaked)))
            .await
            .status(),
        202
    );
    // What only the deleted manifest named goes with the next sweep, however
    // it is fetched before: by a reader, by a writer's pull, with a HEAD.
    for client in [&reader, &writer] {
        assert_eq!(client.get(&name, &blob(&secret_layer)).await.status(), 200);
        assert_eq!(client.head(&name, &blob(&leaked_cfg)).await.status(), 200);
    }
    // A reader is granted no push scope, so its "push" HEAD confirms nothing.
    assert_eq!(
        reader
            .head_to_push(&name, &blob(&secret_layer))
            .await
            .status(),
        200
    );
    // The writer goes on with its push: the pending layer, and the mount.
    assert_eq!(
        writer.head_to_push(&name, &blob(&pending)).await.status(),
        200
    );
    assert_eq!(
        writer.head_to_push(&other, &blob(&shared)).await.status(),
        200
    );
    assert_eq!(
        sweep().await.unwrap().links,
        2,
        "the secret layer, its config"
    );
    for client in [&oci, &reader, &writer] {
        assert_eq!(client.get(&name, &blob(&secret_layer)).await.status(), 404);
        assert_eq!(client.get(&name, &blob(&leaked_cfg)).await.status(), 404);
    }
    assert_eq!(
        ref_count(&srv, &sha(&secret_layer)).await,
        Some(0),
        "nothing links the layer any more: the blob outbox deletes it"
    );

    // The other manifest pulls whole, and the push in progress completes.
    assert_eq!(reader.get(&name, "manifests/kept").await.status(), 200);
    for bytes in [&shared, &kept_cfg] {
        let resp = reader.get(&name, &blob(bytes)).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.bytes().await.unwrap().as_ref(), bytes.as_slice());
    }
    pass(59).await;
    assert_eq!(sweep().await.unwrap().links, 0, "confirmed 59 minutes ago");
    let cfg = config("riscv64");
    writer.push_blob(&name, &cfg).await;
    let resp = writer
        .put_manifest(&name, "next", OCI_MANIFEST, &image(&cfg, &[&pending]))
        .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    writer.push_blob(&other, &cfg).await;
    let resp = writer
        .put_manifest(&other, "1", OCI_MANIFEST, &image(&cfg, &[&shared]))
        .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());

    // A layer nobody confirms or names within the grace period goes, read
    // or not.
    let abandoned = writer
        .push_blob(&name, format!("abandoned layer {}", unique()).as_bytes())
        .await;
    pass(59).await;
    assert_eq!(
        writer
            .get(&name, &format!("blobs/{abandoned}"))
            .await
            .status(),
        200
    );
    pass(2).await;
    assert_eq!(sweep().await.unwrap().links, 1);
    assert_eq!(
        writer
            .get(&name, &format!("blobs/{abandoned}"))
            .await
            .status(),
        404
    );
}

#[tokio::test]
async fn deleting_an_image_never_frees_a_layer_another_image_uses() {
    // Sweeps with zero TTLs release every unreferenced link of the database,
    // so this test has one of its own.
    let srv = common::start_with(
        common::fresh_pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            ..Default::default()
        },
    )
    .await;
    let repo = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let oci = admin_oci(&srv).await;
    let shared: Vec<u8> = format!("shared layer {}", unique()).into_bytes();
    let a = oci
        .push_image(&format!("{repo}/a"), "1", "amd64", &shared)
        .await;
    let b = oci
        .push_image(&format!("{repo}/b"), "1", "amd64", &shared)
        .await;
    let layer = sha(&shared);
    assert_eq!(ref_count(&srv, &layer).await, Some(2), "one link per image");

    let sweep = || {
        forge_server::images::gc::sweep_once(
            &srv.pool,
            chrono::Duration::zero(),
            chrono::Duration::zero(),
            chrono::Duration::zero(),
        )
    };
    assert_eq!(
        oci.delete(&format!("{repo}/a"), &format!("manifests/{a}"))
            .await
            .status(),
        202
    );
    sweep().await.unwrap();
    assert_eq!(
        ref_count(&srv, &layer).await,
        Some(1),
        "image a's link released"
    );
    assert_eq!(
        oci.get(&format!("{repo}/b"), &format!("blobs/{layer}"))
            .await
            .status(),
        200
    );
    assert_eq!(
        oci.get(&format!("{repo}/a"), &format!("blobs/{layer}"))
            .await
            .status(),
        404
    );

    assert_eq!(
        oci.delete(&format!("{repo}/b"), &format!("manifests/{b}"))
            .await
            .status(),
        202
    );
    sweep().await.unwrap();
    assert_eq!(ref_count(&srv, &layer).await, Some(0));
    let queued: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM blob_outbox WHERE sha256 = $1 AND processed_at IS NULL)",
    )
    .bind(layer.trim_start_matches("sha256:"))
    .fetch_one(&srv.pool)
    .await
    .unwrap();
    assert!(queued, "the last reference queued the blob for deletion");

    // Abandoned uploads release their chunks.
    let name = format!("{repo}/c");
    let auth = oci.bearer(&name, "pull,push").await;
    let resp = srv
        .client()
        .post(format!("{}/v2/{name}/blobs/uploads/", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap();
    let location = resp.headers()[LOCATION].to_str().unwrap().to_string();
    let chunk = format!("abandoned {}", unique()).into_bytes();
    srv.client()
        .patch(format!("{}{location}", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .body(chunk.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ref_count(&srv, &sha(&chunk)).await, Some(1));
    let summary = sweep().await.unwrap();
    assert!(summary.uploads >= 1);
    assert_eq!(ref_count(&srv, &sha(&chunk)).await, Some(0));
}

#[tokio::test]
async fn retention_keeps_newest_tags_and_drops_old_untagged_manifests() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    let mut digests = Vec::new();
    for i in 0..4 {
        digests.push(
            oci.push_image(
                &name,
                &format!("v{i}"),
                "amd64",
                format!("layer {i}").as_bytes(),
            )
            .await,
        );
    }
    // Push times in order, a day apart; v0's manifest lost its tag long ago.
    for (i, tag) in ["v0", "v1", "v2", "v3"].iter().enumerate() {
        sqlx::query("UPDATE oci_tag SET updated_at = now() - make_interval(days => $1) WHERE repository_id = $2 AND tag = $3")
            .bind(10 - i as i32)
            .bind(repo_id)
            .bind(tag)
            .execute(&srv.pool)
            .await
            .unwrap();
    }
    assert_eq!(oci.delete(&name, "manifests/v0").await.status(), 202);
    sqlx::query(
        "UPDATE oci_manifest SET untagged_since = now() - interval '30 days' WHERE digest = $1",
    )
    .bind(&digests[0])
    .execute(&srv.pool)
    .await
    .unwrap();

    let policy = json!({"version": 1, "rules": [
        {"id": "keep-2", "keep_last_n_tags": 2},
        {"id": "untagged", "delete_untagged_after_days": 7}
    ]});
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": policy}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    // A NuGet-shaped rule is refused for a docker repository.
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": {"version": 1, "rules": [{"id": "x", "action": "hard_delete", "criteria": {"keep_last_n": 1}}]}}),
    )
    .await;
    assert_eq!(resp.status(), 422);

    let preview: Value = admin_post(
        &srv,
        &format!("/admin/repositories/{repo}/retention/preview"),
        json!({}),
    )
    .await
    .json()
    .await
    .unwrap();
    let tags: Vec<&str> = preview["image_decisions"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["tag"].as_str().unwrap())
        .collect();
    assert_eq!(tags, vec!["v1"]);
    assert_eq!(
        preview["image_decisions"]["manifests"][0]["digest"],
        digests[0].as_str()
    );

    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{repo}/retention/run"),
        json!({}),
    )
    .await;
    assert_eq!(resp.status(), 202);
    let worker = forge_core::retention::RetentionWorker::new(
        srv.pool.clone(),
        forge_server::state::RegistryResolver(srv.state.formats.clone()),
        Arc::new(forge_core::repo::NoopCacheInvalidator),
        forge_core::retention::RetentionConfig::default(),
    );
    let summary = worker.tick_repo(repo_id).await.unwrap().expect("a run");
    assert_eq!(summary.deleted, 2, "{summary:?}");
    assert_eq!(oci.get(&name, "manifests/v1").await.status(), 404);
    assert_eq!(
        oci.get(&name, &format!("manifests/{}", digests[1]))
            .await
            .status(),
        200,
        "untagged just now"
    );
    assert_eq!(
        oci.get(&name, &format!("manifests/{}", digests[0]))
            .await
            .status(),
        404
    );
    for tag in ["v2", "v3"] {
        assert_eq!(
            oci.get(&name, &format!("manifests/{tag}")).await.status(),
            200
        );
    }
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM retention_audit WHERE repository_id = $1 ORDER BY id",
    )
    .bind(repo_id)
    .fetch_all(&srv.pool)
    .await
    .unwrap();
    assert_eq!(audit, vec!["delete_tag", "delete_manifest"]);
}

/// A run that deletes one of a digest's tags leaves the manifest to the
/// other: it is not untagged, so an untagged rule never takes it (#510).
#[tokio::test]
async fn retention_deletes_one_tag_of_a_digest_and_keeps_its_manifest() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    let layer = format!("layer {}", unique()).into_bytes();
    let digest = oci.push_image(&name, "1.0", "amd64", &layer).await;
    let manifest = image(&config("amd64"), &[&layer]);
    assert_eq!(
        oci.put_manifest(&name, "1", OCI_MANIFEST, &manifest)
            .await
            .status(),
        201
    );
    // `1.0` was pushed long ago, the alias `1` just now.
    sqlx::query(
        "UPDATE oci_tag SET updated_at = now() - interval '30 days' \
         WHERE repository_id = $1 AND tag = '1.0'",
    )
    .bind(repo_id)
    .execute(&srv.pool)
    .await
    .unwrap();

    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": {"version": 1, "rules": [
            {"id": "old", "tag_older_than_days": 7},
            {"id": "untagged", "delete_untagged_after_days": 1}
        ]}}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{repo}/retention/run"),
        json!({}),
    )
    .await;
    assert_eq!(resp.status(), 202);
    let worker = forge_core::retention::RetentionWorker::new(
        srv.pool.clone(),
        forge_server::state::RegistryResolver(srv.state.formats.clone()),
        Arc::new(forge_core::repo::NoopCacheInvalidator),
        forge_core::retention::RetentionConfig::default(),
    );
    let summary = worker.tick_repo(repo_id).await.unwrap().expect("a run");
    assert_eq!(summary.deleted, 1, "{summary:?}");
    assert_eq!(oci.get(&name, "manifests/1.0").await.status(), 404);
    for reference in ["1", digest.as_str()] {
        assert_eq!(
            oci.get(&name, &format!("manifests/{reference}"))
                .await
                .status(),
            200
        );
    }
    let untagged_since = "SELECT untagged_since IS NOT NULL FROM oci_manifest \
                          WHERE repository_id = $1 AND digest = $2";
    let untagged: bool = sqlx::query_scalar(untagged_since)
        .bind(repo_id)
        .bind(&digest)
        .fetch_one(&srv.pool)
        .await
        .unwrap();
    assert!(!untagged, "`1` still names the manifest");

    // Its last tag gone, the manifest's untagged clock starts.
    assert_eq!(oci.delete(&name, "manifests/1").await.status(), 202);
    let untagged: bool = sqlx::query_scalar(untagged_since)
        .bind(repo_id)
        .bind(&digest)
        .fetch_one(&srv.pool)
        .await
        .unwrap();
    assert!(untagged);
}

#[tokio::test]
async fn image_size_budget_worker_keeps_last_tag_when_target_is_unreachable() {
    let srv = common::start().await;
    let repo = repo_name("dock-budget");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    for i in 0..3 {
        oci.push_image(
            &name,
            &format!("v{i}"),
            "amd64",
            format!("budget layer {i}").as_bytes(),
        )
        .await;
    }
    for (i, tag) in ["v0", "v1", "v2"].iter().enumerate() {
        sqlx::query("UPDATE oci_tag SET updated_at = now() - make_interval(days => $1) WHERE repository_id = $2 AND tag = $3")
            .bind(10 - i as i32)
            .bind(repo_id)
            .bind(tag)
            .execute(&srv.pool)
            .await
            .unwrap();
    }
    let size_before = forge_db::oci_dao::repository_size(&srv.pool, repo_id)
        .await
        .unwrap();
    assert!(size_before > 1);
    let policy = json!({
        "version": 1,
        "size_budget": { "max_bytes": size_before - 1, "target_bytes": 1 },
        "rules": []
    });
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": policy}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let resp = admin_post(
        &srv,
        &format!("/admin/repositories/{repo}/retention/run"),
        json!({}),
    )
    .await;
    assert_eq!(resp.status(), 202);

    let worker = forge_core::retention::RetentionWorker::new(
        srv.pool.clone(),
        forge_server::state::RegistryResolver(srv.state.formats.clone()),
        Arc::new(forge_core::repo::NoopCacheInvalidator),
        forge_core::retention::RetentionConfig::default(),
    );
    let summary = worker.tick_repo(repo_id).await.unwrap().unwrap();
    assert!(summary.deleted > 0);
    assert_eq!(summary.size_before, Some(size_before));
    assert_eq!(summary.target_bytes, Some(1));
    assert_eq!(summary.target_reached, Some(false));
    assert!(summary.size_after.unwrap() > 1);
    assert_eq!(oci.get(&name, "manifests/v0").await.status(), 404);
    assert_eq!(oci.get(&name, "manifests/v1").await.status(), 404);
    assert_eq!(oci.get(&name, "manifests/v2").await.status(), 200);
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT rule_id FROM retention_audit WHERE repository_id = $1")
            .bind(repo_id)
            .fetch_all(&srv.pool)
            .await
            .unwrap();
    assert_eq!(audit, vec!["size_budget"]);
}

/// Claim `repo_id`'s retention run and evaluate its image policy as the
/// worker does, stopping before the apply step so a test can change state
/// in between.
async fn claim_image_run(
    srv: &TestServer,
    repo: &str,
    repo_id: i64,
) -> (
    forge_db::retention_dao::ClaimedRepo,
    uuid::Uuid,
    forge_core::retention::images::ImageRetentionPolicy,
    forge_core::retention::images::ImageDecisions,
    chrono::DateTime<chrono::Utc>,
) {
    let resp = admin_post(
        srv,
        &format!("/admin/repositories/{repo}/retention/run"),
        json!({}),
    )
    .await;
    assert_eq!(resp.status(), 202);
    let mut tx = srv.pool.begin().await.unwrap();
    let (claimed, run_id) = forge_db::retention_dao::claim_next_due_repo(
        &mut tx,
        chrono::Utc::now(),
        chrono::Duration::seconds(300),
        Some(repo_id),
    )
    .await
    .unwrap()
    .expect("due");
    tx.commit().await.unwrap();
    let policy: forge_core::retention::images::ImageRetentionPolicy =
        serde_json::from_value(claimed.policy.clone()).unwrap();
    let now = forge_db::db_now(&srv.pool).await.unwrap();
    let (decisions, _, _) =
        forge_core::retention::images::evaluate_repository(&srv.pool, repo_id, now, &policy)
            .await
            .unwrap();
    (claimed, run_id, policy, decisions, now)
}

async fn apply_image_run(
    srv: &TestServer,
    claimed: &forge_db::retention_dao::ClaimedRepo,
    run_id: uuid::Uuid,
    policy: &forge_core::retention::images::ImageRetentionPolicy,
    decisions: &forge_core::retention::images::ImageDecisions,
    evaluated_at: chrono::DateTime<chrono::Utc>,
) -> forge_db::retention_dao::RunSummary {
    let fence = forge_core::retention::images::ImageRunFence {
        stored_policy: &claimed.policy,
        policy,
        evaluated_at,
    };
    forge_core::retention::images::apply_images(
        &srv.pool,
        claimed.repository_id,
        run_id,
        decisions,
        chrono::Duration::seconds(60),
        false,
        Some(&fence),
        None,
    )
    .await
    .unwrap()
}

/// An image retention run stops applying once its policy changes (here: to
/// dry run) or it loses its lease, as a package retention run does (#215).
#[tokio::test]
async fn image_retention_stops_when_its_policy_changes_or_its_lease_is_lost() {
    let srv = common::start().await;
    let oci = admin_oci(&srv).await;
    let policy = json!({"version": 1, "rules": [{"id": "keep-1", "keep_last_n_tags": 1}]});
    for lose_lease in [false, true] {
        let repo = repo_name("dock");
        let created = create_repo(
            &srv,
            json!({"name": repo, "kind": "hosted", "format": "docker"}),
        )
        .await;
        let repo_id = created["id"].as_i64().unwrap();
        let name = format!("{repo}/app");
        for i in 0..4 {
            oci.push_image(
                &name,
                &format!("v{i}"),
                "amd64",
                format!("layer {repo} {i}").as_bytes(),
            )
            .await;
            sqlx::query("UPDATE oci_tag SET updated_at = now() - make_interval(days => $1) WHERE repository_id = $2 AND tag = $3")
                .bind(10 - i)
                .bind(repo_id)
                .bind(format!("v{i}"))
                .execute(&srv.pool)
                .await
                .unwrap();
        }
        let resp = admin_put(
            &srv,
            &format!("/admin/repositories/{repo}/retention"),
            json!({"policy": policy}),
        )
        .await;
        assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
        let (claimed, run_id, parsed, decisions, now) = claim_image_run(&srv, &repo, repo_id).await;
        assert_eq!(decisions.tags.len(), 3);

        if lose_lease {
            sqlx::query("UPDATE retention_run SET current_run_id = gen_random_uuid() WHERE repository_id = $1")
                .bind(repo_id)
                .execute(&srv.pool)
                .await
                .unwrap();
        } else {
            let mut dry_run = policy.clone();
            dry_run["dry_run_only"] = json!(true);
            forge_db::retention_dao::write_policy(&srv.pool, repo_id, Some(&dry_run))
                .await
                .unwrap();
        }

        let summary = apply_image_run(&srv, &claimed, run_id, &parsed, &decisions, now).await;
        assert_eq!(
            (summary.deleted, summary.skipped),
            (0, 3),
            "lose_lease={lose_lease}"
        );
        for i in 0..4 {
            assert_eq!(
                oci.get(&name, &format!("manifests/v{i}")).await.status(),
                200,
                "lose_lease={lose_lease}"
            );
        }
    }
}

/// Image retention re-evaluates an image under its lock before applying
/// what it decided for it (#215): a tag newer ones deleted since now keeps,
/// a tag pulled since, and a referrer whose subject was tagged again are
/// skipped; the rest is applied.
#[tokio::test]
async fn image_retention_re_evaluates_each_image_under_its_lock() {
    let srv = common::start().await;
    let oci = admin_oci(&srv).await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let pushed_days_ago = |image: &'static str, tag: String, days: i32| {
        let pool = srv.pool.clone();
        async move {
            sqlx::query("UPDATE oci_tag SET updated_at = now() - make_interval(days => $1) WHERE repository_id = $2 AND image = $3 AND tag = $4")
                .bind(days)
                .bind(repo_id)
                .bind(image)
                .bind(tag)
                .execute(&pool)
                .await
                .unwrap();
        }
    };

    // `keep`: five tags, the two newest kept.
    let keep = format!("{repo}/keep");
    for i in 0..5 {
        oci.push_image(
            &keep,
            &format!("k{i}"),
            "amd64",
            format!("keep {repo} {i}").as_bytes(),
        )
        .await;
        pushed_days_ago("keep", format!("k{i}"), 10 - i).await;
    }
    // `pulled`: a tag pushed long ago and never pulled.
    let pulled = format!("{repo}/pulled");
    oci.push_image(&pulled, "p0", "amd64", format!("pulled {repo}").as_bytes())
        .await;
    pushed_days_ago("pulled", "p0".into(), 60).await;
    // `signed`: an image and its signature, both untagged for a month.
    let signed = format!("{repo}/signed");
    let layer = format!("signed {repo}").into_bytes();
    let subject = oci.push_image(&signed, "s", "amd64", &layer).await;
    let subject_manifest = image(&config("amd64"), &[&layer]);
    let empty_cfg = b"{}";
    let sig = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": sha(empty_cfg), "size": 2},
        "layers": [],
        "subject": {"mediaType": OCI_MANIFEST, "digest": subject, "size": subject_manifest.len()},
    })
    .to_string()
    .into_bytes();
    let resp = oci
        .put_manifest(&signed, &sha(&sig), OCI_MANIFEST, &sig)
        .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    assert_eq!(oci.delete(&signed, "manifests/s").await.status(), 202);
    sqlx::query("UPDATE oci_manifest SET untagged_since = now() - interval '30 days' WHERE repository_id = $1 AND image = 'signed'")
        .bind(repo_id)
        .execute(&srv.pool)
        .await
        .unwrap();

    let policy = json!({"version": 1, "rules": [
        {"id": "keep-2", "image_prefix": "keep", "keep_last_n_tags": 2},
        {"id": "unpulled", "image_prefix": "pulled", "tag_not_pulled_for_days": 30},
        {"id": "untagged", "image_prefix": "signed", "delete_untagged_after_days": 7}
    ]});
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": policy}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let (claimed, run_id, parsed, decisions, now) = claim_image_run(&srv, &repo, repo_id).await;
    let mut tags: Vec<&str> = decisions.tags.iter().map(|t| t.tag.as_str()).collect();
    tags.sort_unstable();
    assert_eq!(tags, ["k0", "k1", "k2", "p0"]);
    let mut manifests: Vec<&str> = decisions
        .manifests
        .iter()
        .map(|m| m.digest.as_str())
        .collect();
    manifests.sort_unstable();
    let sig_digest = sha(&sig);
    let mut doomed = vec![subject.as_str(), sig_digest.as_str()];
    doomed.sort_unstable();
    assert_eq!(manifests, doomed);

    // Meanwhile: the newest `keep` tag is deleted, `p0` is pulled, and the
    // signed image is tagged again.
    assert_eq!(oci.delete(&keep, "manifests/k4").await.status(), 202);
    assert_eq!(oci.get(&pulled, "manifests/p0").await.status(), 200);
    let resp = oci
        .put_manifest(&signed, "again", OCI_MANIFEST, &subject_manifest)
        .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());

    let summary = apply_image_run(&srv, &claimed, run_id, &parsed, &decisions, now).await;
    assert_eq!((summary.deleted, summary.skipped), (2, 4), "{summary:?}");
    for (tag, status) in [("k0", 404), ("k1", 404), ("k2", 200), ("k3", 200)] {
        assert_eq!(
            oci.get(&keep, &format!("manifests/{tag}")).await.status(),
            status,
            "{tag}"
        );
    }
    assert_eq!(oci.get(&pulled, "manifests/p0").await.status(), 200);
    for digest in [&subject, &sig_digest] {
        assert_eq!(
            oci.get(&signed, &format!("manifests/{digest}"))
                .await
                .status(),
            200,
            "{digest}"
        );
    }
}

#[tokio::test]
async fn image_budget_keeps_a_child_and_its_referrer_when_a_new_index_uses_it() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    let layer = format!("retention child {}", unique()).into_bytes();
    let child = oci.push_image(&name, "child", "amd64", &layer).await;
    let child_manifest = image(&config("amd64"), &[&layer]);
    let sig = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": sha(b"{}"), "size": 2},
        "layers": [],
        "subject": {"mediaType": OCI_MANIFEST, "digest": child, "size": child_manifest.len()},
    })
    .to_string()
    .into_bytes();
    assert_eq!(
        oci.put_manifest(&name, &sha(&sig), OCI_MANIFEST, &sig)
            .await
            .status(),
        201
    );
    assert_eq!(oci.delete(&name, "manifests/child").await.status(), 202);
    let sig_digest = sha(&sig);
    sqlx::query(
        "UPDATE oci_manifest SET untagged_since = now() - interval '30 days' \
         WHERE repository_id = $1 AND image = 'app' AND digest = ANY($2)",
    )
    .bind(repo_id)
    .bind(vec![child.clone(), sig_digest.clone()])
    .execute(&srv.pool)
    .await
    .unwrap();

    let policy = json!({
        "version": 1,
        "size_budget": { "max_bytes": 1, "target_bytes": 0 },
        "rules": []
    });
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": policy}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let (claimed, run_id, parsed, decisions, now) = claim_image_run(&srv, &repo, repo_id).await;
    let mut decided: Vec<_> = decisions
        .manifests
        .iter()
        .map(|manifest| manifest.digest.as_str())
        .collect();
    decided.sort_unstable();
    let mut expected = vec![child.as_str(), sig_digest.as_str()];
    expected.sort_unstable();
    assert_eq!(decided, expected);

    let index = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [{
            "mediaType": OCI_MANIFEST,
            "digest": child,
            "size": child_manifest.len(),
            "platform": {"architecture": "amd64", "os": "linux"}
        }]
    })
    .to_string()
    .into_bytes();
    let index_digest = sha(&index);
    let response = oci
        .put_manifest(&name, &index_digest, OCI_INDEX, &index)
        .await;
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());

    let summary = apply_image_run(&srv, &claimed, run_id, &parsed, &decisions, now).await;
    assert_eq!((summary.deleted, summary.skipped), (0, 2));
    for digest in [&child, &sig_digest] {
        assert_eq!(
            oci.get(&name, &format!("manifests/{digest}"))
                .await
                .status(),
            200,
            "{digest}"
        );
    }
}

/// A subject the budget planned to delete is tagged again before the run
/// applies, by a tag the rules would delete on a later run: the subject keeps
/// that tag, so neither it nor its signature goes.
#[tokio::test]
async fn image_budget_keeps_a_referrer_whose_subject_was_tagged_again() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    let layer = format!("retention subject {}", unique()).into_bytes();
    let subject = oci.push_image(&name, "subject", "amd64", &layer).await;
    let subject_manifest = image(&config("amd64"), &[&layer]);
    let sig = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": "application/vnd.dev.cosign.artifact.sig.v1+json",
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": sha(b"{}"), "size": 2},
        "layers": [],
        "subject": {"mediaType": OCI_MANIFEST, "digest": subject, "size": subject_manifest.len()},
    })
    .to_string()
    .into_bytes();
    let sig_digest = sha(&sig);
    assert_eq!(
        oci.put_manifest(&name, &sig_digest, OCI_MANIFEST, &sig)
            .await
            .status(),
        201
    );
    assert_eq!(oci.delete(&name, "manifests/subject").await.status(), 202);

    // `keep_last_n_tags: 0` deletes every tag, the one added below included,
    // but not in this run: it was not there when the run evaluated.
    let policy = json!({
        "version": 1,
        "size_budget": { "max_bytes": 1, "target_bytes": 0 },
        "rules": [{ "id": "no-tags", "keep_last_n_tags": 0 }]
    });
    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": policy}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let (claimed, run_id, parsed, decisions, now) = claim_image_run(&srv, &repo, repo_id).await;
    let decided: Vec<_> = decisions
        .manifests
        .iter()
        .map(|manifest| manifest.digest.as_str())
        .collect();
    assert_eq!(decided, vec![subject.as_str(), sig_digest.as_str()]);

    let response = oci
        .put_manifest(&name, "again", OCI_MANIFEST, &subject_manifest)
        .await;
    assert_eq!(response.status(), 201, "{}", response.text().await.unwrap());

    let summary = apply_image_run(&srv, &claimed, run_id, &parsed, &decisions, now).await;
    assert_eq!((summary.deleted, summary.skipped), (0, 2));
    for digest in [&subject, &sig_digest] {
        assert_eq!(
            oci.get(&name, &format!("manifests/{digest}"))
                .await
                .status(),
            200,
            "{digest}"
        );
    }
}

/// The budget deletes a manifest's tags together, and only when the
/// manifest goes with them: an alias whose manifest keeps the image's last
/// tag is not deleted for nothing.
#[tokio::test]
async fn image_budget_deletes_all_tags_of_a_manifest_or_none() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let app = format!("{repo}/app");
    let old_layer = format!("old {}", unique()).into_bytes();
    let old = oci.push_image(&app, "1.0", "amd64", &old_layer).await;
    let old_manifest = image(&config("amd64"), &[&old_layer]);
    assert_eq!(
        oci.put_manifest(&app, "1", OCI_MANIFEST, &old_manifest)
            .await
            .status(),
        201
    );
    oci.push_image(&app, "2.0", "amd64", format!("new {}", unique()).as_bytes())
        .await;
    let tool = format!("{repo}/tool");
    let tool_layer = format!("tool {}", unique()).into_bytes();
    oci.push_image(&tool, "1.0", "amd64", &tool_layer).await;
    let tool_manifest = image(&config("amd64"), &[&tool_layer]);
    assert_eq!(
        oci.put_manifest(&tool, "latest", OCI_MANIFEST, &tool_manifest)
            .await
            .status(),
        201
    );
    // `app`'s old release and both tags of `tool` are the least recently used.
    sqlx::query(
        "UPDATE oci_tag SET updated_at = now() - interval '60 days' \
         WHERE repository_id = $1 AND (image = 'tool' OR tag IN ('1.0', '1'))",
    )
    .bind(repo_id)
    .execute(&srv.pool)
    .await
    .unwrap();

    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": {
            "version": 1,
            "size_budget": { "max_bytes": 1, "target_bytes": 0 },
            "rules": []
        }}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let (claimed, run_id, parsed, decisions, now) = claim_image_run(&srv, &repo, repo_id).await;
    let mut tags: Vec<_> = decisions
        .tags
        .iter()
        .map(|t| format!("{}:{}", t.image, t.tag))
        .collect();
    tags.sort_unstable();
    assert_eq!(tags, vec!["app:1", "app:1.0"]);
    let manifests: Vec<_> = decisions
        .manifests
        .iter()
        .map(|m| m.digest.as_str())
        .collect();
    assert_eq!(manifests, vec![old.as_str()]);

    let summary = apply_image_run(&srv, &claimed, run_id, &parsed, &decisions, now).await;
    assert_eq!((summary.deleted, summary.skipped), (3, 0));
    assert_eq!(oci.get(&app, "manifests/1.0").await.status(), 404);
    assert_eq!(oci.get(&app, "manifests/2.0").await.status(), 200);
    for tag in ["1.0", "latest"] {
        assert_eq!(
            oci.get(&tool, &format!("manifests/{tag}")).await.status(),
            200
        );
    }
}

/// A tag that clients only resolve with a HEAD, as containerd does while it
/// holds the digest, counts as pulled for `tag_not_pulled_for_days` (#197).
#[tokio::test]
async fn a_manifest_head_counts_as_a_pull_for_retention() {
    let srv = common::start().await;
    let repo = repo_name("dock");
    let created = create_repo(
        &srv,
        json!({"name": repo, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let repo_id = created["id"].as_i64().unwrap();
    let oci = admin_oci(&srv).await;
    let name = format!("{repo}/app");
    for tag in ["resolved", "idle"] {
        oci.push_image(&name, tag, "amd64", format!("layer {tag}").as_bytes())
            .await;
    }
    // Both pushed and last pulled long ago.
    sqlx::query(
        "UPDATE oci_tag SET updated_at = now() - interval '60 days' WHERE repository_id = $1",
    )
    .bind(repo_id)
    .execute(&srv.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE oci_manifest SET last_pulled_at = now() - interval '60 days' \
         WHERE repository_id = $1",
    )
    .bind(repo_id)
    .execute(&srv.pool)
    .await
    .unwrap();

    let resp = oci.head(&name, "manifests/resolved").await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().contains_key("docker-content-digest"));

    let resp = admin_put(
        &srv,
        &format!("/admin/repositories/{repo}/retention"),
        json!({"policy": {"version": 1, "rules": [
            {"id": "stale", "tag_not_pulled_for_days": 30}
        ]}}),
    )
    .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let preview: Value = admin_post(
        &srv,
        &format!("/admin/repositories/{repo}/retention/preview"),
        json!({}),
    )
    .await
    .json()
    .await
    .unwrap();
    let tags: Vec<&str> = preview["image_decisions"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["tag"].as_str().unwrap())
        .collect();
    assert_eq!(tags, vec!["idle"], "{preview}");
}

#[tokio::test]
async fn anonymous_pulls_where_the_repository_allows_them() {
    let srv = common::start_with(
        common::fresh_pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            ..Default::default()
        },
    )
    .await;
    srv.set_auth_settings(serde_json::json!({"anonymous_mode": "all"}))
        .await;
    let open = repo_name("dock");
    let closed = repo_name("dock");
    create_repo(
        &srv,
        json!({"name": open, "kind": "hosted", "format": "docker", "anonymous_read": true}),
    )
    .await;
    create_repo(
        &srv,
        json!({"name": closed, "kind": "hosted", "format": "docker"}),
    )
    .await;
    let admin = admin_oci(&srv).await;
    let digest = admin
        .push_image(&format!("{open}/app"), "1", "amd64", b"public layer")
        .await;
    admin
        .push_image(&format!("{closed}/app"), "1", "amd64", b"private layer")
        .await;

    // `docker pull` without login: challenge, anonymous token, pull.
    let anonymous = Oci::new(&srv, None);
    let resp = anonymous.get(&format!("{open}/app"), "manifests/1").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["docker-content-digest"], digest.as_str());
    // The anonymous token grants nothing on a closed repository, and never
    // a push.
    let resp = anonymous.get(&format!("{closed}/app"), "manifests/1").await;
    assert_eq!(resp.status(), 401);
    let resp = anonymous
        .put_manifest(
            &format!("{open}/app"),
            "2",
            OCI_MANIFEST,
            &image(b"{}", &[]),
        )
        .await;
    assert_eq!(resp.status(), 401);
}
