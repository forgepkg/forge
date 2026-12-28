//! Integration tests of apt repositories (`/repository/{repo}`): uploads
//! (Nexus' raw body, a form, `PUT`), the redeploy policy, the signed indexes
//! (`InRelease`, `Release.gpg`, `Packages` and their `by-hash` copies),
//! downloads and deletes from the pool, path traversal, package selectors,
//! signing key rotation, import and expiry, the format's options, and proxies of a
//! mock mirror (files served unchanged, packages checked against the
//! upstream's index, the cache while the upstream is down). Requires Docker
//! (Postgres + versitygw via the shared harness), or
//! `FORGE_TEST_DATABASE_URL` / `FORGE_TEST_S3_ENDPOINT`.
//!
//! The same flows run with the real `apt-get` and `gpgv` in CI
//! (`.github/scripts/apt-e2e.sh`).

mod common;

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::response::IntoResponse;
use common::{unique, TestServer};
use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey};
use serde_json::{json, Value};
use sha2::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn sha256(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

/// A binary package of `control` (a whole control file), its control
/// member gzip-compressed, with a small data member.
fn deb_of(control: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(control.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "./control", control.as_bytes())
        .unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar.into_inner().unwrap()).unwrap();
    let control_tar = gz.finish().unwrap();
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in [
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", control_tar),
        ("data.tar", control.as_bytes().repeat(3)),
    ] {
        out.extend_from_slice(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name,
                0,
                0,
                0,
                100644,
                data.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn deb(name: &str, version: &str, arch: &str, section: &str) -> Vec<u8> {
    deb_of(&format!(
        "Package: {name}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: Forge <forge@example.com>\n\
         Section: {section}\nDepends: libc6 (>= 2.34)\nDescription: {name} for the tests\n It greets.\n"
    ))
}

/// `POST /admin/repositories` with `body`: status and body.
async fn admin_create(srv: &TestServer, body: Value) -> (StatusCode, String) {
    let (u, p) = srv.admin_basic();
    let resp = srv
        .client()
        .post(format!("{}/admin/repositories", srv.base_url))
        .basic_auth(&u, Some(&p))
        .json(&body)
        .send()
        .await
        .unwrap();
    (resp.status(), resp.text().await.unwrap())
}

async fn create(srv: &TestServer, body: Value) -> Value {
    let (status, text) = admin_create(srv, body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "create {body}: {text}");
    serde_json::from_str(&text).unwrap()
}

/// An admin API call with the admin's token: status and body.
async fn admin(
    srv: &TestServer,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
    let (u, p) = srv.admin_basic();
    let mut rb = srv
        .client()
        .request(method, format!("{}{path}", srv.base_url))
        .basic_auth(&u, Some(&p));
    if let Some(body) = body {
        rb = rb.json(&body);
    }
    let resp = rb.send().await.unwrap();
    (resp.status(), resp.text().await.unwrap())
}

/// A client of one repository, authenticated with an API token.
struct Apt {
    base: String,
    client: reqwest::Client,
    user: String,
    token: String,
}

impl Apt {
    async fn new(srv: &TestServer, repo: &str) -> Self {
        Apt {
            base: format!("{}/repository/{repo}", srv.base_url),
            client: srv.client(),
            user: srv.admin_user.clone().unwrap(),
            token: srv.admin_token().await,
        }
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}/{path}", self.base))
            .basic_auth(&self.user, Some(&self.token))
    }

    async fn get(&self, path: &str) -> (StatusCode, Vec<u8>) {
        let resp = self.req(reqwest::Method::GET, path).send().await.unwrap();
        (resp.status(), resp.bytes().await.unwrap().to_vec())
    }

    async fn text(&self, path: &str) -> String {
        let (status, body) = self.get(path).await;
        assert_eq!(status, StatusCode::OK, "GET {path}");
        String::from_utf8(body).unwrap()
    }

    /// Nexus' upload: the package as the body of a POST to the repository,
    /// whatever its content type says.
    async fn post(&self, package: &[u8]) -> (StatusCode, String) {
        let resp = self
            .req(reqwest::Method::POST, "")
            .header("content-type", "multipart/form-data")
            .body(package.to_vec())
            .send()
            .await
            .unwrap();
        (resp.status(), resp.text().await.unwrap())
    }
}

/// The repository's public keys, from the admin API.
async fn keys(srv: &TestServer, repo: &str) -> Vec<Value> {
    let (status, text) = admin(
        srv,
        reqwest::Method::GET,
        &format!("/admin/repositories/{repo}/signing-keys"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    serde_json::from_str::<Value>(&text)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn public(key: &Value) -> SignedPublicKey {
    SignedPublicKey::from_string(key["public_key"].as_str().unwrap())
        .unwrap()
        .0
}

/// `InRelease`'s signatures, and the `Release` text they sign.
fn in_release(text: &str) -> (CleartextSignedMessage, String) {
    let (message, _) = CleartextSignedMessage::from_string(text).unwrap();
    let signed = message.signed_text().replace("\r\n", "\n");
    (message, signed)
}

/// `Release`'s `SHA256` entries: (sha256, size, path).
fn release_entries(release: &str) -> Vec<(String, u64, String)> {
    release
        .split("SHA256:\n")
        .nth(1)
        .unwrap()
        .lines()
        .take_while(|l| l.starts_with(' '))
        .map(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            (
                parts[0].to_string(),
                parts[1].parse().unwrap(),
                parts[2].to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn options_are_checked() {
    let srv = common::start().await;
    let name = format!("aptopt{}", unique());
    let (status, text) = admin_create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.contains("distribution"), "{text}");
    for (options, why) in [
        (json!({"distribution": "a/b"}), "distribution"),
        (
            json!({"distribution": "bookworm", "codename": "x"}),
            "no option",
        ),
    ] {
        let (status, text) = admin_create(
            &srv,
            json!({"name": name, "kind": "hosted", "format": "apt", "options": options}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{options}");
        assert!(text.contains(why), "{text}");
    }
    // A proxy has no package delay: its indexes are the upstream's.
    let (status, text) = admin_create(
        &srv,
        json!({"name": name, "kind": "proxy", "format": "apt", "remote_url": "http://127.0.0.1:9/debian",
               "package_delay_seconds": 3600, "options": {"distribution": "bookworm"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.contains("package_delay_seconds"), "{text}");
    // Other formats have no options.
    let (status, _) = admin_create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "raw", "options": {"distribution": "x"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let repo = create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": " bookworm "}}),
    )
    .await;
    assert_eq!(repo["options"], json!({"distribution": "bookworm"}));
    // An update changes it; a required option cannot be cleared.
    let (status, text) = admin(
        &srv,
        reqwest::Method::PUT,
        &format!("/admin/repositories/{name}"),
        Some(json!({"options": {"distribution": "trixie"}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"distribution\":\"trixie\""), "{text}");
    let (status, _) = admin(
        &srv,
        reqwest::Method::PUT,
        &format!("/admin/repositories/{name}"),
        Some(json!({"options": {"distribution": null}})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The formats listing names the option.
    let (_, formats) = admin(&srv, reqwest::Method::GET, "/admin/formats", None).await;
    let formats: Value = serde_json::from_str(&formats).unwrap();
    let apt = formats
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "apt")
        .unwrap();
    assert_eq!(apt["options"][0]["name"], "distribution");
    assert_eq!(apt["signed_indexes"], true);
    assert_eq!(apt["kinds"], json!(["hosted", "proxy"]));
}

#[tokio::test]
async fn hosted_repositories_publish_signed_indexes() {
    let srv = common::start().await;
    let name = format!("apt{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;

    // Nexus' upload, a form and a PUT.
    let hello = deb("hello", "1.0-1", "amd64", "utils");
    let (status, text) = apt.post(&hello).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let form = reqwest::multipart::Form::new().part(
        "package",
        reqwest::multipart::Part::bytes(deb("hello", "1.0-1", "arm64", "utils"))
            .file_name("hello_1.0-1_arm64.deb"),
    );
    let resp = apt
        .req(reqwest::Method::POST, "")
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let tool = deb("tool", "2:3.0~rc1", "all", "contrib/net");
    let resp = apt
        .req(reqwest::Method::PUT, "tool.deb")
        .body(tool.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    // A redeploy is refused; so is what is not a package.
    assert_eq!(apt.post(&hello).await.0, StatusCode::CONFLICT);
    let (status, text) = apt.post(b"not a package").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    let (status, _) = apt
        .post(&deb_of(
            "Package: Bad_Name\nVersion: 1\nArchitecture: amd64\n",
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // So is a control file of more fields than any real one holds.
    let crowded: String = (0..300).map(|i| format!("X-Field-{i}: x\n")).collect();
    let (status, text) = apt
        .post(&deb_of(&format!(
            "Package: crowded\nVersion: 1\nArchitecture: amd64\n{crowded}"
        )))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("more than 256 fields"), "{text}");
    // So is a control file whose relationship fields apt cannot read: one
    // such paragraph would make apt refuse the whole index (#814).
    for (field, value) in [
        ("Depends", "libc6 libssl3"),
        ("Depends", "a,,b"),
        ("Breaks", "foo (<< 1"),
        ("Provides", "foo bar"),
        ("Pre-Depends", "libc6 libssl3"),
        ("Recommends", "a,,b"),
        ("Suggests", "foo (<< 1"),
        ("Enhances", "foo bar"),
        ("Conflicts", "libc6 libssl3"),
        ("Replaces", "a,,b"),
        ("Built-Using", "foo bar"),
        ("Depends", "libc6:am$d64"),
    ] {
        let (status, text) = apt
            .post(&deb_of(&format!(
                "Package: broken\nVersion: 1\nArchitecture: all\n{field}: {value}\n"
            )))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {value}: {text}");
        assert!(text.contains(field), "{field}: {value}: {text}");
    }
    // And a control file over 64 KiB (#797): its stanza would be listed
    // once per architecture of every index generation.
    let (status, text) = apt
        .post(&deb_of(&format!(
            "Package: wordy\nVersion: 1\nArchitecture: all\nDescription: w\n {}\n",
            "w".repeat(64 * 1024)
        )))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("larger than 64 KiB"), "{text}");

    // InRelease is Release, signed with the repository's key.
    let keys = keys(&srv, &name).await;
    assert_eq!(keys.len(), 1);
    let key = public(&keys[0]);
    let (message, signed) = in_release(&apt.text("dists/bookworm/InRelease").await);
    message.verify(&key).unwrap();
    let release = apt.text("dists/bookworm/Release").await;
    assert_eq!(signed.trim_end(), release.trim_end());
    assert!(release.contains("Suite: bookworm\n"), "{release}");
    assert!(
        release.contains("Architectures: all amd64 arm64\n"),
        "{release}"
    );
    assert!(release.contains("Components: contrib main\n"), "{release}");
    assert!(release.contains("Acquire-By-Hash: yes\n"), "{release}");
    let (status, detached) = apt.get("dists/bookworm/Release.gpg").await;
    assert_eq!(status, StatusCode::OK);
    let (signatures, _) = DetachedSignature::from_armor_many(&detached[..]).unwrap();
    let signatures: Vec<DetachedSignature> = signatures.collect::<Result<_, _>>().unwrap();
    assert_eq!(signatures.len(), 1);
    signatures[0].verify(&key, release.as_bytes()).unwrap();

    // Every file Release names is there, by name and by hash.
    let entries = release_entries(&release);
    assert_eq!(entries.len(), 2 * 3 * 3);
    for (sha, size, path) in &entries {
        let (status, named) = apt.get(&format!("dists/bookworm/{path}")).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(
            (sha256(&named), named.len() as u64),
            (sha.clone(), *size),
            "{path}"
        );
        let dir = path.rsplit_once('/').unwrap().0;
        let (status, by_hash) = apt
            .get(&format!("dists/bookworm/{dir}/by-hash/SHA256/{sha}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{path} by hash");
        assert_eq!(by_hash, named);
    }
    let packages = apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert!(packages.contains("Package: hello\n"), "{packages}");
    assert!(
        packages.contains(&format!(
            "Filename: pool/main/h/hello/hello_1.0-1_amd64.deb\nSize: {}\nSHA256: {}\n",
            hello.len(),
            sha256(&hello)
        )),
        "{packages}"
    );
    let contrib = apt
        .text("dists/bookworm/contrib/binary-amd64/Packages")
        .await;
    assert!(
        contrib.contains("Filename: pool/contrib/t/tool/tool_2:3.0~rc1_all.deb\n"),
        "{contrib}"
    );
    let mut gz = Vec::new();
    flate2::read::GzDecoder::new(
        &apt.get("dists/bookworm/main/binary-amd64/Packages.gz")
            .await
            .1[..],
    )
    .read_to_end(&mut gz)
    .unwrap();
    assert_eq!(String::from_utf8(gz).unwrap(), packages);

    // Downloads from the pool, at the package's path only.
    let (status, body) = apt.get("pool/main/h/hello/hello_1.0-1_amd64.deb").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, hello);
    let (status, body) = apt
        .get("pool/contrib/t/tool/tool_2%3a3.0~rc1_all.deb")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, tool);
    for wrong in [
        "pool/contrib/h/hello/hello_1.0-1_amd64.deb",
        "pool/main/x/hello/hello_1.0-1_amd64.deb",
        "pool/main/h/hello/hello_9.9_amd64.deb",
        "pool/main/h/hello/hello.deb",
        "dists/bullseye/InRelease",
        "dists/bookworm/main/binary-s390x/Packages",
    ] {
        assert_eq!(apt.get(wrong).await.0, StatusCode::NOT_FOUND, "{wrong}");
    }

    // A new version makes a new index; the older one's by-hash copies stay.
    let old_hash = &entries
        .iter()
        .find(|(_, _, p)| p == "main/binary-amd64/Packages")
        .unwrap()
        .0;
    let (status, _) = apt.post(&deb("hello", "1.1-1", "amd64", "utils")).await;
    assert_eq!(status, StatusCode::CREATED);
    let newer = apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert!(newer.contains("Version: 1.0-1\n") && newer.contains("Version: 1.1-1\n"));
    assert!(
        newer.find("Version: 1.0-1").unwrap() < newer.find("Version: 1.1-1").unwrap(),
        "versions in Debian order"
    );
    let (status, older) = apt
        .get(&format!(
            "dists/bookworm/main/binary-amd64/by-hash/SHA256/{old_hash}"
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(String::from_utf8(older).unwrap(), packages);

    // DELETE of a pool file deletes the version, and the index follows.
    let resp = apt
        .req(
            reqwest::Method::DELETE,
            "pool/main/h/hello/hello_1.0-1_amd64.deb",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let after = apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert!(!after.contains("Version: 1.0-1\n"), "{after}");
    assert_eq!(
        apt.get("pool/main/h/hello/hello_1.0-1_amd64.deb").await.0,
        StatusCode::NOT_FOUND
    );

    // The web UI's browse lists every version, `-` or not.
    let (u, p) = srv.admin_basic();
    let browse: Value = srv
        .client()
        .get(format!("{}/browse/packages?repo={name}", srv.base_url))
        .basic_auth(&u, Some(&p))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = browse["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"hello:amd64"), "{browse}");
}

/// The by-hash copies of an index stay a day after a newer index replaces
/// it, counted from the replacement, however old the index was (#762).
/// A writer cannot take a repository's indexes past what they may hold
/// (#761): an architecture dpkg does not know is refused, and so is a
/// package of a component past the cap, while the indexes keep working.
#[tokio::test]
async fn architectures_and_components_are_bounded() {
    let srv = common::start().await;
    let name = format!("apt{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    let (status, text) = apt.post(&deb("hello", "1.0-1", "amd64", "utils")).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");

    // An architecture of the right spelling that dpkg does not know.
    let (status, text) = apt.post(&deb("odd", "1", "a1", "utils")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("not an architecture"), "{text}");
    // dpkg's own, of any kind, are taken.
    for arch in ["arm64", "musl-linux-riscv64", "all"] {
        let (status, text) = apt.post(&deb("multi", "1", arch, "utils")).await;
        assert_eq!(status, StatusCode::CREATED, "{arch}: {text}");
    }

    // `main` and 7 more components fill the repository.
    for c in 1..8 {
        let (status, text) = apt
            .post(&deb(&format!("pkg{c}"), "1", "amd64", &format!("c{c}/x")))
            .await;
        assert_eq!(status, StatusCode::CREATED, "c{c}: {text}");
    }
    // A ninth is refused, naming the cap.
    let (status, text) = apt.post(&deb("pkg8", "1", "amd64", "c8/x")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("8 components"), "{text}");
    // A component the repository holds still takes packages.
    let (status, text) = apt.post(&deb("more", "1", "i386", "c3/x")).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");

    // The indexes still work: signed, listing the 8 components and the
    // packages.
    let keys = keys(&srv, &name).await;
    let (message, signed) = in_release(&apt.text("dists/bookworm/InRelease").await);
    message.verify(&public(&keys[0])).unwrap();
    assert!(
        signed.contains("Components: c1 c2 c3 c4 c5 c6 c7 main\n"),
        "{signed}"
    );
    assert!(!signed.contains(" c8/"), "{signed}");
    assert!(!signed.contains("binary-a1/"), "{signed}");
    let packages = apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert!(packages.contains("Package: hello\n"), "{packages}");
    let packages = apt.text("dists/bookworm/c3/binary-i386/Packages").await;
    assert!(packages.contains("Package: more\n"), "{packages}");
    assert!(apt.text("key.asc").await.contains("BEGIN PGP PUBLIC KEY"));

    // Deleting the last package of a component frees its place.
    let (status, _) = apt.get("pool/c7/p/pkg7/pkg7_1_amd64.deb").await;
    assert_eq!(status, StatusCode::OK);
    let resp = apt
        .req(reqwest::Method::DELETE, "pool/c7/p/pkg7/pkg7_1_amd64.deb")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let (status, text) = apt.post(&deb("pkg8", "1", "amd64", "c8/x")).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
}

#[tokio::test]
async fn by_hash_copies_stay_a_day_after_the_index_is_replaced() {
    let srv = common::start().await;
    let name = format!("aptbyhash{}", unique());
    let repo = create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "bookworm"}}),
    )
    .await;
    let repo_id = repo["id"].as_i64().expect("repository id");
    let apt = Apt::new(&srv, &name).await;
    let by_hash = |packages: &str| {
        format!(
            "dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
            sha256(packages.as_bytes())
        )
    };
    // Move every file and the generation of the repository back by `days`.
    let age = |days: i32| {
        let pool = srv.pool.clone();
        async move {
            sqlx::query(
                "UPDATE raw_file SET checked_at = checked_at - make_interval(days => $2),
                     superseded_at = superseded_at - make_interval(days => $2)
                 WHERE repository_id = $1",
            )
            .bind(repo_id)
            .bind(days)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "UPDATE repository_index SET generated_at = generated_at - make_interval(days => $2)
                 WHERE repository_id = $1",
            )
            .bind(repo_id)
            .bind(days)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // The first index, made two days before the next one.
    assert_eq!(
        apt.post(&deb("hello", "1.0-1", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    let first = apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert_eq!(apt.get(&by_hash(&first)).await.0, StatusCode::OK);
    age(2).await;

    // A publish replaces it; its by-hash copy is still served.
    assert_eq!(
        apt.post(&deb("hello", "1.1-1", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    let second = apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert_ne!(second, first);
    let (status, body) = apt.get(&by_hash(&first)).await;
    assert_eq!(status, StatusCode::OK, "the replaced index's by-hash copy");
    assert_eq!(body, first.as_bytes());

    // Less than a day after the replacement, the next index keeps it.
    assert_eq!(
        apt.post(&deb("hello", "1.2-1", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    let third = apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert_eq!(apt.get(&by_hash(&first)).await.0, StatusCode::OK);
    assert_eq!(apt.get(&by_hash(&second)).await.0, StatusCode::OK);

    // A day after it was replaced, the next index prunes it; the copy of the
    // index replaced just now stays.
    sqlx::query(
        "UPDATE raw_file SET superseded_at = now() - interval '25 hours'
         WHERE repository_id = $1 AND path = $2",
    )
    .bind(repo_id)
    .bind(by_hash(&first))
    .execute(&srv.pool)
    .await
    .unwrap();
    assert_eq!(
        apt.post(&deb("hello", "1.3-1", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    apt.text("dists/bookworm/main/binary-amd64/Packages").await;
    assert_eq!(apt.get(&by_hash(&first)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(apt.get(&by_hash(&second)).await.0, StatusCode::OK);
    assert_eq!(apt.get(&by_hash(&third)).await.0, StatusCode::OK);
}

/// Send `method path` as it is (no client-side normalization).
/// A server with a database of its own, and an apt hosted repository with
/// the package `hello`, its index made.
async fn indexed() -> (TestServer, String, Apt) {
    let srv = common::start_with(
        common::fresh_pool().await,
        common::ServerOpts {
            bootstrap_admin: Some((format!("admin{}@example.com", unique()), "adminpw".into())),
            ..Default::default()
        },
    )
    .await;
    let name = format!("aptbusy{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "stable"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    let (status, text) = apt.post(&deb("hello", "1.0", "amd64", "utils")).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    apt.text("dists/stable/InRelease").await;
    (srv, name, apt)
}

/// A request that finds the index current does not wait for one that is
/// making it: a slow generation holds up only those that need it (#765).
#[tokio::test]
async fn a_current_index_is_served_while_another_is_made() {
    let (srv, _, apt) = indexed().await;
    let first = apt.text("dists/stable/InRelease").await;

    // A request that found another package makes the index with it, and
    // waits where it stores it.
    let mut blocker = srv.pool.begin().await.unwrap();
    sqlx::query("SELECT fingerprint FROM repository_index FOR UPDATE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let other = deb("other", "1.0", "amd64", "utils");
    assert_eq!(apt.post(&other).await.0, StatusCode::CREATED);
    let making = tokio::spawn({
        let request = apt.req(reqwest::Method::GET, "dists/stable/InRelease");
        async move { request.send().await.unwrap().text().await.unwrap() }
    });
    common::wait_for_lock_wait(&srv.pool, &["%FROM repository_index%FOR UPDATE%"]).await;

    // The package is deleted again: the stored index is the current one.
    let resp = apt
        .req(
            reqwest::Method::DELETE,
            "pool/main/o/other/other_1.0_amd64.deb",
        )
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
    let served = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        apt.text("dists/stable/InRelease"),
    )
    .await
    .expect("served while the other request makes its index");
    assert_eq!(served, first);
    assert!(!making.is_finished());

    blocker.rollback().await.unwrap();
    assert_eq!(making.await.unwrap(), first);
}

/// A repository that changes faster than its index is made, or whose index
/// cannot be made, serves the last one, whole, instead of 503 or 500; the
/// requests waiting behind a failure do not each repeat it (#765).
#[tokio::test]
async fn the_last_index_is_served_while_no_newer_one_can_be_made() {
    const PACKAGES: &str = "dists/stable/main/binary-amd64/Packages";
    let (srv, _, apt) = indexed().await;
    let first = apt.text("dists/stable/InRelease").await;
    let packages = apt.text(PACKAGES).await;

    // Whatever stores an index finds a package changed since it was read.
    let on_store = async |statement: &str| {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE SEQUENCE IF NOT EXISTS index_attempts;
             CREATE OR REPLACE FUNCTION on_store() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 PERFORM nextval('index_attempts');
                 {statement};
                 RETURN NEW;
             END $$;
             CREATE OR REPLACE TRIGGER on_store BEFORE INSERT ON repository_index
             FOR EACH ROW EXECUTE FUNCTION on_store();"
        )))
        .execute(&srv.pool)
        .await
        .unwrap();
    };
    on_store("PERFORM pg_sleep(0.5); UPDATE component SET updated_at = clock_timestamp()").await;
    let other = deb("other", "1.0", "amd64", "utils");
    assert_eq!(apt.post(&other).await.0, StatusCode::CREATED);
    let served = futures_util::future::join_all((0..8).map(|n| {
        let path = if n % 2 == 0 {
            "dists/stable/InRelease"
        } else {
            PACKAGES
        };
        apt.get(path)
    }))
    .await;
    for (n, (status, body)) in served.into_iter().enumerate() {
        assert_eq!(status, StatusCode::OK);
        let expected = if n % 2 == 0 { &first } else { &packages };
        assert_eq!(String::from_utf8(body).unwrap(), *expected);
    }
    // One request tried, three times; the others waited for it.
    let attempts: i64 = sqlx::query_scalar("SELECT last_value FROM index_attempts")
        .fetch_one(&srv.pool)
        .await
        .unwrap();
    assert_eq!(attempts, 3);

    on_store("RAISE EXCEPTION 'no index today'").await;
    assert_eq!(apt.text("dists/stable/InRelease").await, first);

    // A repository without an index yet has none to serve.
    let name = format!("aptnone{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "stable"}}),
    )
    .await;
    let none = Apt::new(&srv, &name).await;
    let (status, _) = none.get("dists/stable/InRelease").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    // Once it can be made, the index has the new package.
    sqlx::raw_sql("DROP TRIGGER on_store ON repository_index")
        .execute(&srv.pool)
        .await
        .unwrap();
    assert_ne!(apt.text("dists/stable/InRelease").await, first);
    assert!(apt.text(PACKAGES).await.contains("Package: other\n"));
    assert_eq!(none.get("dists/stable/InRelease").await.0, StatusCode::OK);
}

async fn raw_status(srv: &TestServer, method: &str, path: &str, auth: &str) -> u16 {
    let addr = srv.base_url.trim_start_matches("http://");
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {auth}\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    text.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status in {text:?}"))
}

#[tokio::test]
async fn path_traversal_is_refused() {
    use base64::Engine as _;
    let srv = common::start().await;
    let name = format!("apttrav{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    assert_eq!(
        apt.post(&deb("hello", "1.0", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    let auth =
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", apt.user, apt.token));
    for (method, path) in [
        ("GET", "dists/bookworm/../../../etc/passwd"),
        ("GET", "dists/%2e%2e/bookworm/InRelease"),
        ("GET", "pool/main/h/hello/%2e%2e/hello_1.0_amd64.deb"),
        ("GET", "pool/main/h%2Fhello/hello_1.0_amd64.deb"),
        ("GET", "pool//main/h/hello/hello_1.0_amd64.deb"),
        ("GET", "pool/main/h/hello/..%5chello_1.0_amd64.deb"),
        ("PUT", "..%2fx.deb"),
        ("PUT", "%2e%2e/x.deb"),
        ("DELETE", "pool/main/h/hello/%2e%2e/hello_1.0_amd64.deb"),
    ] {
        let status = raw_status(&srv, method, &format!("/repository/{name}/{path}"), &auth).await;
        assert!(
            status == 400 || status == 404,
            "{method} {path} answered {status}"
        );
    }
    // The package is untouched.
    assert_eq!(
        apt.get("pool/main/h/hello/hello_1.0_amd64.deb").await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn signing_keys_rotate() {
    let srv = common::start().await;
    let name = format!("aptkeys{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "stable"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    assert_eq!(
        apt.post(&deb("hello", "1.0", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    let old = keys(&srv, &name).await.remove(0);
    let path = format!("/admin/repositories/{name}/signing-keys");

    // A second key: both sign until the older is deleted.
    let (status, text) = admin(&srv, reqwest::Method::POST, &path, Some(json!({}))).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let new: Value = serde_json::from_str(&text).unwrap();
    assert!(new.get("secret_key").is_none());
    let (message, _) = in_release(&apt.text("dists/stable/InRelease").await);
    assert_eq!(message.signatures().len(), 2);
    message.verify(&public(&old)).unwrap();
    message.verify(&public(&new)).unwrap();
    let release = apt.text("dists/stable/Release").await;
    let (_, detached) = apt.get("dists/stable/Release.gpg").await;
    let (signatures, _) = DetachedSignature::from_armor_many(&detached[..]).unwrap();
    assert_eq!(signatures.count(), 2);
    let _ = release;
    // key.asc holds both keys.
    let armored = apt.text("key.asc").await;
    let (keyring, _) = SignedPublicKey::from_armor_many(armored.as_bytes()).unwrap();
    assert_eq!(keyring.count(), 2);

    // The older key goes; the last key stays.
    let fingerprint = old["fingerprint"].as_str().unwrap();
    let (status, _) = admin(
        &srv,
        reqwest::Method::DELETE,
        &format!("{path}/{fingerprint}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = admin(
        &srv,
        reqwest::Method::DELETE,
        &format!("{path}/{}", new["fingerprint"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (message, _) = in_release(&apt.text("dists/stable/InRelease").await);
    assert_eq!(message.signatures().len(), 1);
    message.verify(&public(&new)).unwrap();
    assert!(message.verify(&public(&old)).is_err());

    // An imported key signs too; importing it twice conflicts.
    let imported = forge_server::indexes::signing::Key::generate("Imported <i@example.com>")
        .unwrap()
        .to_sealable()
        .unwrap();
    let (status, text) = admin(
        &srv,
        reqwest::Method::POST,
        &path,
        Some(json!({"secret_key": imported})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let (status, _) = admin(
        &srv,
        reqwest::Method::POST,
        &path,
        Some(json!({"secret_key": imported})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, text) = admin(
        &srv,
        reqwest::Method::POST,
        &path,
        Some(json!({"secret_key": "not a key"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    let (message, _) = in_release(&apt.text("dists/stable/InRelease").await);
    assert_eq!(message.signatures().len(), 2);

    // Proxies have no keys.
    let proxy = format!("aptkeysproxy{}", unique());
    create(
        &srv,
        json!({"name": proxy, "kind": "proxy", "format": "apt", "remote_url": "http://127.0.0.1:9/debian",
               "options": {"distribution": "bookworm"}}),
    )
    .await;
    let (status, _) = admin(
        &srv,
        reqwest::Method::GET,
        &format!("/admin/repositories/{proxy}/signing-keys"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// An ASCII-armored Ed25519 secret key, made a day ago, as an administrator
/// imports one: its primary key expires `expires_in` seconds from now (in
/// the past when negative; `None` is never), and is revoked if `revoked`.
/// With the key, when it expires: its creation time plus its lifetime.
fn key_to_import(
    expires_in: Option<i64>,
    revoked: bool,
) -> (String, Option<chrono::DateTime<chrono::Utc>>) {
    use pgp::composed::{ArmorOptions, EncryptionCaps, KeyType, SecretKeyParamsBuilder};
    use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::types::{Duration, KeyDetails, Password, Tag, Timestamp};
    use rand_core_06::OsRng;

    const DAY: u32 = 86_400;
    let created = Timestamp::now().as_secs() - DAY;
    let expires = expires_in.map(|seconds| {
        chrono::DateTime::from_timestamp(i64::from(created + DAY) + seconds, 0).unwrap()
    });
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .created_at(Timestamp::from_secs(created))
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id("Imported <imported@example.com>".into());
    let mut key = params.build().unwrap().generate(OsRng).unwrap();
    let self_signature = |typ: SignatureType, subpackets: Vec<SubpacketData>| {
        let mut config = SignatureConfig::from_key(OsRng, &key.primary_key, typ).unwrap();
        config.hashed_subpackets = [
            SubpacketData::SignatureCreationTime(Timestamp::now()),
            SubpacketData::IssuerFingerprint(key.primary_key.fingerprint()),
        ]
        .into_iter()
        .chain(subpackets)
        .map(|data| Subpacket::regular(data).unwrap())
        .collect();
        config
    };
    let user = &key.details.users[0];
    let lifetime = expires_in.map(|seconds| {
        let lifetime = u32::try_from(i64::from(DAY) + seconds).unwrap();
        SubpacketData::KeyExpirationTime(Duration::from_secs(lifetime))
    });
    let flags = SubpacketData::KeyFlags(user.signatures[0].key_flags());
    let certification = self_signature(
        SignatureType::CertPositive,
        std::iter::once(flags).chain(lifetime).collect(),
    )
    .sign_certification(
        &key.primary_key,
        key.primary_key.public_key(),
        &Password::empty(),
        Tag::UserId,
        &user.id,
    )
    .unwrap();
    let revocation = revoked.then(|| {
        self_signature(SignatureType::KeyRevocation, Vec::new())
            .sign_key(
                &key.primary_key,
                &Password::empty(),
                key.primary_key.public_key(),
            )
            .unwrap()
    });
    key.details.users[0].signatures = vec![certification];
    key.details.revocation_signatures.extend(revocation);
    let armored = key.to_armored_string(ArmorOptions::default()).unwrap();
    (armored, expires)
}

/// An imported key that is expired or revoked is refused with the reason;
/// one that expires later is accepted and shows its expiry, and once it has
/// expired it signs no longer: the other keys sign, and with none left the
/// index answers 503 with the reason until a key is added.
#[tokio::test]
async fn signing_keys_expire() {
    let srv = common::start().await;
    let name = format!("aptexpiry{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "stable"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    let path = format!("/admin/repositories/{name}/signing-keys");
    let import = |secret_key: String| {
        let (srv, path) = (&srv, &path);
        async move {
            let body = Some(json!({"secret_key": secret_key}));
            let (status, text) = admin(srv, reqwest::Method::POST, path, body).await;
            let key = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
            (status, text, key)
        }
    };
    let expiry = |key: &Value| {
        key["expires_at"]
            .as_str()
            .map(|at| chrono::DateTime::parse_from_rfc3339(at).unwrap().to_utc())
    };

    // The key Forge generated never expires.
    let generated = keys(&srv, &name).await.remove(0);
    assert!(generated["expires_at"].is_null(), "{generated}");

    // Expired a minute ago, or revoked: refused, with the reason.
    let (status, text, _) = import(key_to_import(Some(-60), false).0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("the key expired on 2"), "{text}");
    let (status, text, _) = import(key_to_import(None, true).0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("the key is revoked"), "{text}");
    assert_eq!(keys(&srv, &name).await.len(), 1);

    // One that expires in a year is accepted, and its expiry shown.
    let (secret_key, expires) = key_to_import(Some(365 * 86_400), false);
    let (status, text, lasting) = import(secret_key).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    assert_eq!(expiry(&lasting), expires, "{lasting}");
    let listed = keys(&srv, &name).await;
    assert_eq!(listed.len(), 2);
    assert_eq!(expiry(&listed[1]), expires);

    // One that expires in a few seconds signs until then. Should the
    // machine be so slow that it expired before it was imported, another
    // is made.
    let mut attempts = 0;
    let (brief, expires) = loop {
        let (secret_key, expires) = key_to_import(Some(12), false);
        let (status, text, brief) = import(secret_key).await;
        if status == StatusCode::CREATED {
            assert_eq!(expiry(&brief), expires, "{brief}");
            break (brief, expires.unwrap());
        }
        attempts += 1;
        assert!(
            status == StatusCode::BAD_REQUEST && text.contains("expired") && attempts < 5,
            "{status}: {text}"
        );
    };
    assert_eq!(
        apt.post(&deb("hello", "1.0", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    // An index that was made and fetched before the key expired has its
    // signature; one made later is checked below.
    let (message, _) = in_release(&apt.text("dists/stable/InRelease").await);
    if chrono::Utc::now() < expires {
        assert_eq!(message.signatures().len(), 3);
        message.verify(&public(&brief)).unwrap();
    }

    // Expired, it signs no longer: the next index has the others'
    // signatures only. It stays in the keyring, and shows as expired.
    let wait = expires - chrono::Utc::now() + chrono::Duration::seconds(1);
    tokio::time::sleep(wait.to_std().unwrap_or_default()).await;
    assert_eq!(
        apt.post(&deb("hello", "1.1", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    let (message, _) = in_release(&apt.text("dists/stable/InRelease").await);
    assert_eq!(message.signatures().len(), 2);
    message.verify(&public(&generated)).unwrap();
    message.verify(&public(&lasting)).unwrap();
    assert!(message.verify(&public(&brief)).is_err());
    let (_, detached) = apt.get("dists/stable/Release.gpg").await;
    let (signatures, _) = DetachedSignature::from_armor_many(&detached[..]).unwrap();
    assert_eq!(signatures.count(), 2);
    let armored = apt.text("key.asc").await;
    let (keyring, _) = SignedPublicKey::from_armor_many(armored.as_bytes()).unwrap();
    assert_eq!(keyring.count(), 3);
    let listed = keys(&srv, &name).await;
    assert!(
        expiry(&listed[2]).unwrap() < chrono::Utc::now(),
        "{listed:?}"
    );

    // The last key expired: no index is made, unsigned or with a signature
    // apt refuses. The answer says why.
    for key in [&generated, &lasting] {
        let fingerprint = key["fingerprint"].as_str().unwrap();
        let (status, _) = admin(
            &srv,
            reqwest::Method::DELETE,
            &format!("{path}/{fingerprint}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    for file in [
        "dists/stable/InRelease",
        "dists/stable/Release.gpg",
        "key.asc",
    ] {
        let (status, body) = apt.get(file).await;
        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{file}: {body}");
        assert!(
            body.contains("no signing key that can sign") && body.contains("the key expired on 2"),
            "{file}: {body}"
        );
        assert!(
            body.contains(brief["fingerprint"].as_str().unwrap()),
            "{body}"
        );
    }
    // Packages are uploaded and downloaded meanwhile.
    assert_eq!(
        apt.post(&deb("hello", "1.2", "amd64", "utils")).await.0,
        StatusCode::CREATED
    );
    let (status, _) = apt.get("pool/main/h/hello/hello_1.2_amd64.deb").await;
    assert_eq!(status, StatusCode::OK);
    // The administrator still sees the key, and adds one: the index is back.
    assert_eq!(keys(&srv, &name).await.len(), 1);
    let (status, text) = admin(&srv, reqwest::Method::POST, &path, Some(json!({}))).await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let added: Value = serde_json::from_str(&text).unwrap();
    let (message, _) = in_release(&apt.text("dists/stable/InRelease").await);
    assert_eq!(message.signatures().len(), 1);
    message.verify(&public(&added)).unwrap();
}

#[tokio::test]
async fn package_selectors_limit_downloads() {
    let srv = common::start().await;
    let name = format!("aptsel{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "hosted", "format": "apt", "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    for package in ["internal-tool", "other-tool"] {
        assert_eq!(
            apt.post(&deb(package, "1.0", "amd64", "utils")).await.0,
            StatusCode::CREATED
        );
    }
    let caller = srv.caller().await;
    let selector = srv.create_selector(&["internal-*"]).await;
    srv.grant_role(caller.id, &[(&name, "read", Some(selector))])
        .await;
    let get = |path: String| {
        let client = srv.client();
        let caller = &caller;
        async move {
            client
                .get(path)
                .basic_auth(&caller.username, Some(&caller.token))
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    let base = format!("{}/repository/{name}", srv.base_url);
    assert_eq!(
        get(format!(
            "{base}/pool/main/i/internal-tool/internal-tool_1.0_amd64.deb"
        ))
        .await,
        StatusCode::OK
    );
    assert_eq!(
        get(format!(
            "{base}/pool/main/o/other-tool/other-tool_1.0_amd64.deb"
        ))
        .await,
        StatusCode::NOT_FOUND
    );
    // The signed index is everyone's who reads the repository.
    assert_eq!(
        get(format!("{base}/dists/bookworm/InRelease")).await,
        StatusCode::OK
    );
}

// ── Proxies ─────────────────────────────────────────────────────────────────

/// A mock mirror: `/debian/dists/bookworm/...` and `/debian/pool/...`. Like
/// Jetty and Tomcat (Nexus, Artifactory) it drops a segment's path
/// parameters (`;x`) before it looks the file up.
#[derive(Default)]
struct Mirror {
    files: Mutex<std::collections::HashMap<String, Vec<u8>>>,
    /// Requests per path.
    seen: Mutex<std::collections::HashMap<String, usize>>,
    down: AtomicBool,
    requests: AtomicUsize,
}

async fn mirror(state: Arc<Mirror>) -> String {
    let router = axum::Router::new().route(
        "/{*path}",
        axum::routing::get(
            move |axum::extract::Path(path): axum::extract::Path<String>| {
                let state = state.clone();
                async move {
                    state.requests.fetch_add(1, Ordering::SeqCst);
                    *state.seen.lock().unwrap().entry(path.clone()).or_default() += 1;
                    if state.down.load(Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    let file = path
                        .split('/')
                        .map(|segment| segment.split(';').next().unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("/");
                    match state.files.lock().unwrap().get(&file) {
                        Some(body) => body.clone().into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn proxies_serve_the_upstream_unchanged() {
    let srv = common::start().await;
    let state = Arc::new(Mirror::default());
    let url = mirror(state.clone()).await;
    let hello = deb("hello", "2.10-3", "amd64", "devel");
    let bad = deb("bad", "1.0", "amd64", "devel");
    let in_release =
        b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\n".to_vec();
    let packages = format!(
        "Package: hello\nVersion: 2.10-3\nFilename: pool/main/h/hello/hello_2.10-3_amd64.deb\nSize: {}\nSHA256: {}\n\n\
         Package: bad\nVersion: 1.0\nFilename: pool/main/b/bad/bad_1.0_amd64.deb\nSize: {}\nSHA256: {}\n",
        hello.len(),
        sha256(&hello),
        bad.len(),
        "0".repeat(64)
    );
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(packages.as_bytes()).unwrap();
    let packages_gz = gz.finish().unwrap();
    {
        let mut files = state.files.lock().unwrap();
        files.insert("debian/dists/bookworm/InRelease".into(), in_release.clone());
        files.insert(
            "debian/dists/bookworm/main/binary-amd64/Packages.gz".into(),
            packages_gz.clone(),
        );
        files.insert(
            format!(
                "debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
                sha256(&packages_gz)
            ),
            packages_gz.clone(),
        );
        files.insert(
            "debian/pool/main/h/hello/hello_2.10-3_amd64.deb".into(),
            hello.clone(),
        );
        files.insert("debian/pool/main/b/bad/bad_1.0_amd64.deb".into(), bad);
        // A by-hash copy whose content is not its hash.
        files.insert(
            format!(
                "debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
                "1".repeat(64)
            ),
            b"forged".to_vec(),
        );
    }
    let name = format!("aptproxy{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "proxy", "format": "apt", "remote_url": format!("{url}/debian/"),
               "metadata_ttl_seconds": 1, "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;

    // The upstream's files, unchanged.
    let (status, body) = apt.get("dists/bookworm/InRelease").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, in_release);
    let (status, body) = apt
        .get(&format!(
            "dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
            sha256(&packages_gz)
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, packages_gz);
    let (status, body) = apt.get("pool/main/h/hello/hello_2.10-3_amd64.deb").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, hello);
    // Another distribution is not this proxy's.
    assert_eq!(
        apt.get("dists/bullseye/InRelease").await.0,
        StatusCode::NOT_FOUND
    );
    // A package or a by-hash copy that is not what the index says is refused.
    assert_eq!(
        apt.get("pool/main/b/bad/bad_1.0_amd64.deb").await.0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        apt.get(&format!(
            "dists/bookworm/main/binary-amd64/by-hash/SHA256/{}",
            "1".repeat(64)
        ))
        .await
        .0,
        StatusCode::BAD_GATEWAY
    );
    // Uploads go to hosted repositories.
    assert_eq!(apt.post(&hello).await.0, StatusCode::METHOD_NOT_ALLOWED);

    // Down: what was cached is served, the metadata TTL past or not, and a
    // package is never asked for again.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    state.down.store(true, Ordering::SeqCst);
    let (status, body) = apt.get("dists/bookworm/InRelease").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, in_release);
    let before = state.requests.load(Ordering::SeqCst);
    let (status, body) = apt.get("pool/main/h/hello/hello_2.10-3_amd64.deb").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, hello);
    assert_eq!(state.requests.load(Ordering::SeqCst), before);
    assert_eq!(
        state.seen.lock().unwrap()["debian/pool/main/h/hello/hello_2.10-3_amd64.deb"],
        1
    );
}

/// A selector-scoped reader of a proxy reads no pool file whose package the
/// path does not name, nor one under a path with path parameters (`;x`) an
/// upstream servlet container drops (#799); a reader every package is
/// visible to reads the former. The signed index stays everyone's.
#[tokio::test]
async fn proxies_keep_pool_files_of_no_package_from_selectors() {
    let srv = common::start().await;
    let state = Arc::new(Mirror::default());
    let url = mirror(state.clone()).await;
    let openssh = deb("openssh-server", "9.2p1-2+deb12u3", "amd64", "net");
    let readme = b"no package's file".to_vec();
    let in_release =
        b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\n".to_vec();
    {
        let mut files = state.files.lock().unwrap();
        files.insert("debian/dists/bookworm/InRelease".into(), in_release.clone());
        files.insert(
            "debian/pool/main/o/openssh/openssh-server_9.2p1-2+deb12u3_amd64.deb".into(),
            openssh.clone(),
        );
        files.insert("debian/pool/main/I/Internal/README".into(), readme.clone());
    }
    let name = format!("aptproxysel{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "proxy", "format": "apt", "remote_url": format!("{url}/debian/"),
               "options": {"distribution": "bookworm"}}),
    )
    .await;
    let caller = srv.caller().await;
    let selector = srv.create_selector(&["internal-*"]).await;
    srv.grant_role(caller.id, &[(&name, "read", Some(selector))])
        .await;
    let get = |path: &str| {
        let request = srv
            .client()
            .get(format!("{}/repository/{name}/{path}", srv.base_url))
            .basic_auth(&caller.username, Some(&caller.token));
        async move { request.send().await.unwrap().status() }
    };
    let smuggled = "pool/main/o/openssh;x/openssh-server_9.2p1-2+deb12u3_amd64.deb;x";
    let unnamed = "pool/main/I/Internal/README";

    assert_eq!(
        get("pool/main/o/openssh/openssh-server_9.2p1-2+deb12u3_amd64.deb").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(get(smuggled).await, StatusCode::NOT_FOUND);
    assert_eq!(get(unnamed).await, StatusCode::NOT_FOUND);
    assert_eq!(get("dists/bookworm/InRelease").await, StatusCode::OK);

    // Every package is the administrator's: the file of no package is
    // served, and then kept from the reader too. A `;` names no pool file.
    let apt = Apt::new(&srv, &name).await;
    let (status, body) = apt.get(unnamed).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, readme);
    assert_eq!(get(unnamed).await, StatusCode::NOT_FOUND);
    assert_eq!(apt.get(smuggled).await.0, StatusCode::NOT_FOUND);
    assert!(state.seen.lock().unwrap().keys().all(|p| !p.contains(';')));
}

/// The Debian security archive keeps its packages under `pool/updates/…`
/// (`Filename: pool/updates/main/o/openssl/…`), listed in the component's
/// own `dists/<distribution>/main/binary-<arch>/Packages` (#750). A hosted
/// repository's packages are only at their own path.
#[tokio::test]
async fn proxies_serve_the_security_archives_pool() {
    let srv = common::start().await;
    let state = Arc::new(Mirror::default());
    let url = mirror(state.clone()).await;
    let libssl = deb("libssl3", "3.0.17-1~deb12u3", "amd64", "libs");
    let bad = deb("bad", "1.0", "amd64", "devel");
    let packages = format!(
        "Package: libssl3\nVersion: 3.0.17-1~deb12u3\n\
         Filename: pool/updates/main/o/openssl/libssl3_3.0.17-1~deb12u3_amd64.deb\nSize: {}\nSHA256: {}\n\n\
         Package: bad\nVersion: 1.0\nFilename: pool/updates/main/b/bad/bad_1.0_amd64.deb\nSize: {}\nSHA256: {}\n",
        libssl.len(),
        sha256(&libssl),
        bad.len(),
        "0".repeat(64)
    );
    {
        let mut files = state.files.lock().unwrap();
        files.insert(
            "debian-security/dists/bookworm-security/main/binary-amd64/Packages".into(),
            packages.into_bytes(),
        );
        files.insert(
            "debian-security/pool/updates/main/o/openssl/libssl3_3.0.17-1~deb12u3_amd64.deb".into(),
            libssl.clone(),
        );
        files.insert(
            "debian-security/pool/updates/main/b/bad/bad_1.0_amd64.deb".into(),
            bad,
        );
    }
    let name = format!("aptsecurity{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "proxy", "format": "apt",
               "remote_url": format!("{url}/debian-security"),
               "options": {"distribution": "bookworm-security"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;

    let (status, body) = apt
        .get("pool/updates/main/o/openssl/libssl3_3.0.17-1~deb12u3_amd64.deb")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, libssl);
    // Checked against the index of `main`, the component under `updates/`.
    assert_eq!(
        apt.get("pool/updates/main/b/bad/bad_1.0_amd64.deb").await.0,
        StatusCode::BAD_GATEWAY
    );
    assert!(state
        .seen
        .lock()
        .unwrap()
        .contains_key("debian-security/dists/bookworm-security/main/binary-amd64/Packages"));

    // A hosted package is not found below an area of the pool, and is not
    // deleted through one.
    let hosted = format!("apt{}", unique());
    create(
        &srv,
        json!({"name": hosted, "kind": "hosted", "format": "apt", "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &hosted).await;
    let hello = deb("hello", "1.0-1", "amd64", "utils");
    assert_eq!(apt.post(&hello).await.0, StatusCode::CREATED);
    let elsewhere = "pool/updates/main/h/hello/hello_1.0-1_amd64.deb";
    assert_eq!(apt.get(elsewhere).await.0, StatusCode::NOT_FOUND);
    let resp = apt
        .req(reqwest::Method::DELETE, elsewhere)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let (status, body) = apt.get("pool/main/h/hello/hello_1.0-1_amd64.deb").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, hello);
}

/// The `Packages` index of `bookworm/main/binary-amd64` listing `deb` as
/// `hello` 2.10-3.
fn hello_index(deb: &[u8]) -> Vec<u8> {
    format!(
        "Package: hello\nVersion: 2.10-3\nFilename: pool/main/h/hello/hello_2.10-3_amd64.deb\nSize: {}\nSHA256: {}\n",
        deb.len(),
        sha256(deb)
    )
    .into_bytes()
}

/// A mock mirror with `files` (paths below `/debian/`) and an apt proxy of
/// it whose metadata TTL is a second.
async fn proxy_of(srv: &TestServer, files: Vec<(String, Vec<u8>)>) -> (Arc<Mirror>, Apt, String) {
    let state = Arc::new(Mirror::default());
    let url = mirror(state.clone()).await;
    state.files.lock().unwrap().extend(
        files
            .into_iter()
            .map(|(path, body)| (format!("debian/{path}"), body)),
    );
    let name = format!("aptverified{}", unique());
    create(
        srv,
        json!({"name": name, "kind": "proxy", "format": "apt", "remote_url": format!("{url}/debian/"),
               "metadata_ttl_seconds": 1, "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(srv, &name).await;
    (state, apt, name)
}

const HELLO: &str = "pool/main/h/hello/hello_2.10-3_amd64.deb";

/// A `by-hash` copy is checked against its digest for every hash type apt
/// asks for, not only `SHA256` (#760).
#[tokio::test]
async fn proxies_check_by_hash_copies_of_every_hash_type() {
    let srv = common::start().await;
    let content = b"Translation-en".to_vec();
    let digests = [
        ("MD5Sum", hex::encode(md5::Md5::digest(&content))),
        ("SHA1", hex::encode(sha1::Sha1::digest(&content))),
        ("SHA512", hex::encode(sha2::Sha512::digest(&content))),
    ];
    let mut files: Vec<_> = digests
        .iter()
        .map(|(kind, hex)| {
            (
                format!("dists/bookworm/main/i18n/by-hash/{kind}/{hex}"),
                content.clone(),
            )
        })
        .collect();
    // Copies whose content is not their digest.
    for (kind, hex) in &digests {
        files.push((
            format!(
                "dists/bookworm/main/i18n/by-hash/{kind}/{}",
                "1".repeat(hex.len())
            ),
            b"forged".to_vec(),
        ));
    }
    let (_, apt, _) = proxy_of(&srv, files).await;
    for (kind, hex) in &digests {
        let path = format!("dists/bookworm/main/i18n/by-hash/{kind}/{hex}");
        assert_eq!(
            apt.get(&path).await,
            (StatusCode::OK, content.clone()),
            "{kind}"
        );
        let forged = format!(
            "dists/bookworm/main/i18n/by-hash/{kind}/{}",
            "1".repeat(hex.len())
        );
        assert_eq!(apt.get(&forged).await.0, StatusCode::BAD_GATEWAY, "{kind}");
    }
}

/// A package the proxy could not check (no index lists it, as Ubuntu's
/// `_all` packages) is not kept for good: a new copy at its path replaces it
/// once the metadata TTL has passed (#760).
#[tokio::test]
async fn proxies_revalidate_packages_they_could_not_check() {
    let srv = common::start().await;
    let unlisted = "pool/main/h/hello/hello-doc_2.10-3_all.deb";
    let doc = deb("hello-doc", "2.10-3", "all", "doc");
    let (state, apt, _) = proxy_of(&srv, vec![(unlisted.into(), doc.clone())]).await;
    assert_eq!(apt.get(unlisted).await, (StatusCode::OK, doc));
    let doc2 = deb("hello-doc", "2.10-3", "all", "docs");
    state
        .files
        .lock()
        .unwrap()
        .insert(format!("debian/{unlisted}"), doc2.clone());
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(apt.get(unlisted).await, (StatusCode::OK, doc2));
}

/// A checked package is kept for good, and an administrator evicts it:
/// **Invalidate cache** has it fetched again and checked anew, and a delete
/// of its path removes it (#760).
#[tokio::test]
async fn invalidate_cache_and_deletes_evict_checked_packages() {
    let srv = common::start().await;
    let hello = deb("hello", "2.10-3", "amd64", "devel");
    let (state, apt, name) = proxy_of(
        &srv,
        vec![
            (
                "dists/bookworm/main/binary-amd64/Packages".into(),
                hello_index(&hello),
            ),
            (HELLO.into(), hello.clone()),
        ],
    )
    .await;
    let upstream = format!("debian/{HELLO}");
    let seen = || state.seen.lock().unwrap()[&upstream];
    assert_eq!(apt.get(HELLO).await, (StatusCode::OK, hello.clone()));
    // The upstream re-uploads the package under its path, and its index
    // names the new one.
    let hello2 = deb("hello", "2.10-3", "amd64", "utils");
    {
        let mut files = state.files.lock().unwrap();
        files.insert(upstream.clone(), hello2.clone());
        files.insert(
            "debian/dists/bookworm/main/binary-amd64/Packages".into(),
            hello_index(&hello2),
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    // Kept for good: not asked for again.
    assert_eq!(apt.get(HELLO).await, (StatusCode::OK, hello.clone()));
    assert_eq!(seen(), 1);

    let (status, text) = admin(
        &srv,
        reqwest::Method::POST,
        &format!("/admin/repositories/{name}/proxy-cache/invalidate"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let invalidated: Value = serde_json::from_str(&text).unwrap();
    assert!(
        invalidated["files_expired"].as_u64().unwrap() >= 1,
        "{text}"
    );
    assert_eq!(apt.get(HELLO).await, (StatusCode::OK, hello2.clone()));
    assert_eq!(seen(), 2);
    // The new copy was checked, and is kept for good again.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(apt.get(HELLO).await, (StatusCode::OK, hello2.clone()));
    assert_eq!(seen(), 2);

    // A delete of the path evicts it at once.
    let (status, text) = admin(
        &srv,
        reqwest::Method::DELETE,
        &format!("/admin/repositories/{name}/files?path={HELLO}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["deleted"], 1);
    assert_eq!(apt.get(HELLO).await, (StatusCode::OK, hello2));
    assert_eq!(seen(), 3);
}

/// Pointing a proxy at another upstream empties its cache: neither a package
/// kept for good nor an index within its metadata TTL is the previous
/// upstream's any more (#806). An update that keeps the URL keeps the files.
#[tokio::test]
async fn a_repointed_proxy_serves_the_new_upstreams_files() {
    const PACKAGES: &str = "dists/bookworm/main/binary-amd64/Packages";
    const RELEASE: &str = "dists/bookworm/InRelease";
    let srv = common::start().await;
    // Two mirrors with another build of one package under the same path.
    let mut mirrors = Vec::new();
    for section in ["devel", "utils"] {
        let hello = deb("hello", "2.10-3", "amd64", section);
        let files = [
            (HELLO, hello.clone()),
            (PACKAGES, hello_index(&hello)),
            (RELEASE, format!("Release of {section}").into_bytes()),
        ];
        let state = Arc::new(Mirror::default());
        let url = mirror(state.clone()).await;
        state.files.lock().unwrap().extend(
            files
                .iter()
                .map(|(path, body)| (format!("debian/{path}"), body.clone())),
        );
        mirrors.push((state, format!("{url}/debian/"), files));
    }
    let (first, second) = (&mirrors[0], &mirrors[1]);
    let name = format!("aptrepoint{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "proxy", "format": "apt", "remote_url": first.1,
               "metadata_ttl_seconds": 3600, "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    let update = async |body: Value| {
        let path = format!("/admin/repositories/{name}");
        let (status, text) = admin(&srv, reqwest::Method::PUT, &path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{text}");
    };
    for (path, body) in &first.2 {
        assert_eq!(apt.get(path).await, (StatusCode::OK, body.clone()));
    }

    // The same upstream: the package is served from the cache.
    update(json!({"remote_url": first.1, "metadata_ttl_seconds": 7200})).await;
    for (path, body) in &first.2 {
        assert_eq!(apt.get(path).await, (StatusCode::OK, body.clone()));
    }
    let seen = |path: &str| first.0.seen.lock().unwrap()[&format!("debian/{path}")];
    assert_eq!(seen(HELLO), 1);

    let requests = first.0.requests.load(Ordering::SeqCst);
    update(json!({"remote_url": second.1})).await;
    for (path, body) in &second.2 {
        assert!(
            apt.get(path).await == (StatusCode::OK, body.clone()),
            "{path} is not the new upstream's"
        );
    }
    assert_eq!(first.0.requests.load(Ordering::SeqCst), requests);
}

/// A generation of a mirror without `Acquire-By-Hash` (reprepro's and
/// aptly's default): its `InRelease`, `Release`, `Release.gpg` and
/// `Packages.gz`, the indexes listing `Packages.gz` as it is.
fn generation(version: &str) -> [(&'static str, Vec<u8>); 4] {
    let packages = format!(
        "Package: hello\nVersion: {version}\nFilename: pool/main/h/hello/hello_{version}_amd64.deb\n\
         Size: 1\nSHA256: {}\n",
        "0".repeat(64)
    );
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(packages.as_bytes()).unwrap();
    let packages_gz = gz.finish().unwrap();
    let release = format!(
        "Origin: Vendor\nSuite: bookworm\nVersion: {version}\nComponents: main\nArchitectures: amd64\n\
         SHA256:\n {} {} main/binary-amd64/Packages.gz\n",
        sha256(&packages_gz),
        packages_gz.len()
    );
    let in_release = format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{release}\
         -----BEGIN PGP SIGNATURE-----\n\nsigned {version}\n-----END PGP SIGNATURE-----\n"
    );
    [
        ("dists/bookworm/InRelease", in_release.into_bytes()),
        ("dists/bookworm/Release", release.into_bytes()),
        (
            "dists/bookworm/Release.gpg",
            format!("detached {version}").into_bytes(),
        ),
        ("dists/bookworm/main/binary-amd64/Packages.gz", packages_gz),
    ]
}

/// An upstream without `by-hash` has apt fetch `Packages` at its own path
/// and check it against the `InRelease` it was served: the proxy serves the
/// two from one generation, though apt re-validates only `InRelease` while
/// its lists are current, and each file has its own clock (#798).
#[tokio::test]
async fn proxies_serve_indexes_consistent_with_the_release() {
    let srv = common::start().await;
    let state = Arc::new(Mirror::default());
    let url = mirror(state.clone()).await;
    let publish = |version: &str| {
        let mut files = state.files.lock().unwrap();
        for (path, body) in generation(version) {
            files.insert(format!("vendor/{path}"), body);
        }
    };
    publish("1");
    let name = format!("aptvendor{}", unique());
    create(
        &srv,
        json!({"name": name, "kind": "proxy", "format": "apt", "remote_url": format!("{url}/vendor"),
               "metadata_ttl_seconds": 3600, "options": {"distribution": "bookworm"}}),
    )
    .await;
    let apt = Apt::new(&srv, &name).await;
    // Only the file at `path` is due; the TTL keeps every other one.
    let expire = |path: &'static str| {
        let pool = srv.pool.clone();
        let name = name.clone();
        async move {
            sqlx::query(
                "UPDATE raw_file SET checked_at = NULL WHERE path = $2 \
                 AND repository_id = (SELECT id FROM repository WHERE name = $1)",
            )
            .bind(&name)
            .bind(path)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let current = |version: &str, path: &str| {
        generation(version)
            .into_iter()
            .find(|(p, _)| *p == path)
            .unwrap()
            .1
    };
    let packages = "dists/bookworm/main/binary-amd64/Packages.gz";
    // What `Packages.gz` the `InRelease` served lists.
    let listed = |in_release: &[u8]| {
        let text = String::from_utf8(in_release.to_vec()).unwrap();
        let line = text
            .lines()
            .find(|line| line.ends_with(" main/binary-amd64/Packages.gz"))
            .unwrap()
            .to_string();
        let mut words = line.split_whitespace();
        (
            words.next().unwrap().to_string(),
            words.next().unwrap().parse::<usize>().unwrap(),
        )
    };

    for path in [
        "dists/bookworm/InRelease",
        "dists/bookworm/Release",
        "dists/bookworm/Release.gpg",
        packages,
    ] {
        assert_eq!(apt.get(path).await, (StatusCode::OK, current("1", path)));
    }

    // The upstream publishes; a client re-validates only `InRelease`.
    publish("2");
    expire("dists/bookworm/InRelease").await;
    let (status, in_release) = apt.get("dists/bookworm/InRelease").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(in_release, current("2", "dists/bookworm/InRelease"));
    // The `Packages.gz` served then is the one it lists.
    let (status, body) = apt.get(packages).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((sha256(&body), body.len()), listed(&in_release));
    assert_eq!(body, current("2", packages));
    // `Release` and `Release.gpg` are due once `InRelease` was replaced.
    assert_eq!(
        apt.get("dists/bookworm/Release").await.1,
        current("2", "dists/bookworm/Release")
    );
    assert_eq!(
        apt.get("dists/bookworm/Release.gpg").await.1,
        current("2", "dists/bookworm/Release.gpg")
    );
    // Consistent again. Each replacement made the others due once more (a
    // conditional GET each); then nothing more is asked of the upstream.
    let all = [
        "dists/bookworm/InRelease",
        "dists/bookworm/Release",
        "dists/bookworm/Release.gpg",
        packages,
    ];
    for path in all {
        assert_eq!(apt.get(path).await.1, current("2", path));
    }
    let before = state.requests.load(Ordering::SeqCst);
    for path in all {
        assert_eq!(apt.get(path).await.1, current("2", path));
    }
    assert_eq!(state.requests.load(Ordering::SeqCst), before);

    // The other way round: `Packages.gz` is re-validated first, and the
    // `InRelease` served is then the one that lists it.
    publish("3");
    expire(packages).await;
    let (status, body) = apt.get(packages).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, current("3", packages));
    let (status, in_release) = apt.get("dists/bookworm/InRelease").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(in_release, current("3", "dists/bookworm/InRelease"));
    assert_eq!((sha256(&body), body.len()), listed(&in_release));
}
