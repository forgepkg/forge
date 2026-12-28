//! Integration test: spin up a real Postgres in a container, run the migrations,
//! and assert every expected table exists; refuse a database an earlier
//! build created; and carry an earlier migration's rows through a later one.
//!
//! Requires Docker to be available on the host running the test.

use std::sync::Arc;

use forge_crypto::envelope::{AeadBinding, Algorithm};
use forge_crypto::kms::StaticRootProvider;
use forge_crypto::service::{EnvelopeService, EnvelopeServiceConfig};
use forge_crypto::{ExposeSecret, KeyBytes, PlaintextSecret};
use forge_db::encryption_key_dao::PgKeyStore;
use forge_db::import_dao::{self, NewImport};
use forge_db::repository_dao::{self, NewRepository};
use forge_db::secret_dao;
use sqlx::Row;
use testcontainers_modules::{
    postgres::Postgres,
    testcontainers::{runners::AsyncRunner, ContainerAsync, ImageExt},
};

/// Every table the migrations are expected to create, grouped by domain.
const EXPECTED_TABLES: &[&str] = &[
    "repository",
    "group_member",
    "blob",
    "blob_ingest",
    "blob_outbox",
    "component",
    "asset",
    "proxy_cached_version",
    "proxy_cached_package",
    "proxy_upstream_index",
    "proxy_document",
    "app_user",
    "token",
    // retention
    "retention_run",
    "retention_audit",
    // OIDC login
    "external_identity",
    "session",
    "oidc_flow",
    // credential forwarding
    "validated_credential",
    "validated_credential_tag",
    "auth_success",
    // RBAC
    "role",
    "content_selector",
    "repository_privilege",
    "user_role",
    // trusted publishing
    "trusted_publish_audit",
    "trusted_publisher",
    "workload_api_key_trusted_publisher",
    // device authorization grant (RFC 8628)
    "device_authorization",
    // signed indexes (apt)
    "repository_signing_key",
    "repository_index",
];

/// The credential-forwarding provenance columns of `app_user`: (table, column).
const EXPECTED_CREDFORWARD_COLUMNS: &[(&str, &str)] = &[
    ("app_user", "auth_source"),
    ("app_user", "external_subject"),
    ("app_user", "last_auth_source_at"),
];

/// Unique constraints the OIDC login tables are expected to enforce: (table, columns).
/// We assert these by attempting a duplicate insert below.
const _OIDC_UNIQUE_DOC: &[(&str, &str)] = &[
    ("external_identity", "(issuer, subject)"),
    ("session", "(token_hash)"),
];

/// The retention columns of the repository and content tables: (table, column).
const EXPECTED_RETENTION_COLUMNS: &[(&str, &str)] = &[
    ("repository", "retention_policy"),
    ("repository", "retention_last_run_at"),
    ("asset", "last_downloaded_at"),
    ("asset", "download_count"),
    ("component", "last_downloaded_at"),
    ("proxy_cached_version", "last_downloaded_at"),
];

#[tokio::test]
async fn migrations_create_all_expected_tables() {
    let (server, _container) = server().await;
    let url = fresh_database(&server, "migrations").await;

    let pool = forge_db::connect(&url).await.expect("failed to connect");
    forge_db::migrate(&pool).await.expect("migrations failed");

    // Assert every expected table is present in the public schema.
    let rows = sqlx::query(
        "SELECT table_name FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&pool)
    .await
    .expect("failed to query information_schema.tables");

    let actual: Vec<String> = rows
        .iter()
        .map(|r| r.get::<String, _>("table_name"))
        .collect();

    for expected in EXPECTED_TABLES {
        assert!(
            actual.iter().any(|t| t == expected),
            "expected table `{expected}` to exist after migration; found tables: {actual:?}"
        );
    }

    // Assert the retention columns exist.
    for (table, column) in EXPECTED_RETENTION_COLUMNS {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (\
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2\
             )",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&pool)
        .await
        .expect("failed to query information_schema.columns");

        assert!(
            exists,
            "expected column `{table}.{column}` to exist for retention"
        );
    }

    // Assert the credential-forwarding provenance columns exist.
    for (table, column) in EXPECTED_CREDFORWARD_COLUMNS {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (\
                 SELECT 1 FROM information_schema.columns \
                 WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2\
             )",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&pool)
        .await
        .expect("failed to query information_schema.columns");

        assert!(
            exists,
            "expected column `{table}.{column}` to exist for credential forwarding"
        );
    }

    // `app_user.password_hash` is NULLABLE: an account of another realm has no
    // local password.
    let password_hash_nullable: String = sqlx::query_scalar(
        "SELECT is_nullable FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'app_user' \
           AND column_name = 'password_hash'",
    )
    .fetch_one(&pool)
    .await
    .expect("failed to query password_hash nullability");
    assert_eq!(
        password_hash_nullable, "YES",
        "app_user.password_hash should be nullable"
    );

    // `repository.retention_policy` is jsonb and accepts a well-formed policy
    // document (sanity check that the column type is usable from SQL).
    sqlx::query(
        "INSERT INTO repository (name, kind, retention_policy) \
         VALUES ($1, 'hosted', $2::jsonb)",
    )
    .bind("retention-jsonb-test")
    .bind(
        r#"{"version":1,"enabled":true,"dry_run_only":false,
            "min_run_interval_seconds":3600,
            "rules":[{"id":"r1","action":"hard_delete","release_type":"any",
                      "criteria":{"keep_last_n":10,"older_than_days":90}}]}"#,
    )
    .execute(&pool)
    .await
    .expect("retention_policy column should accept a jsonb policy document");

    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT retention_policy FROM repository WHERE name = $1")
            .bind("retention-jsonb-test")
            .fetch_one(&pool)
            .await
            .expect("failed to read back stored retention_policy");

    assert_eq!(
        stored["version"], 1,
        "round-tripped retention_policy jsonb should preserve its shape"
    );

    // retention_run upsert + lazy creation works (PK = repository_id).
    let repo_id: i64 = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind("retention-jsonb-test")
        .fetch_one(&pool)
        .await
        .expect("failed to read repo id");

    sqlx::query("INSERT INTO retention_run (repository_id) VALUES ($1)")
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("retention_run row should be insertable for a repository");

    // retention_audit row referencing the same repo is insertable.
    sqlx::query(
        "INSERT INTO retention_audit \
             (repository_id, run_id, rule_id, action, target_kind, package_name, version, reason) \
         VALUES ($1, gen_random_uuid(), 'r1', 'hard_delete', 'component', 'Sample.Lib', '1.0.0', '{}'::jsonb)",
    )
    .bind(repo_id)
    .execute(&pool)
    .await
    .expect("retention_audit row should be insertable");

    // -----------------------------------------------------------------------
    // OIDC login: external_identity / session / oidc_flow round-trips
    // -----------------------------------------------------------------------

    // A user to attach an external identity + session to.
    let user_id: i64 = sqlx::query_scalar(
        "INSERT INTO app_user (username, password_hash) VALUES ('oidc-user', 'x') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("app_user insertable");

    // external_identity links (issuer, subject) -> app_user.
    let ext_id: i64 = sqlx::query_scalar(
        "INSERT INTO external_identity (user_id, issuer, subject, email, display_name) \
         VALUES ($1, 'https://issuer.example/v2.0', 'sub-abc', 'u@example.com', 'OIDC User') \
         RETURNING id",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("external_identity row should be insertable");

    // UNIQUE (issuer, subject) is enforced: a duplicate (iss, sub) must fail.
    let dup = sqlx::query(
        "INSERT INTO external_identity (user_id, issuer, subject) \
         VALUES ($1, 'https://issuer.example/v2.0', 'sub-abc')",
    )
    .bind(user_id)
    .execute(&pool)
    .await;
    assert!(
        dup.is_err(),
        "external_identity must enforce UNIQUE (issuer, subject)"
    );

    // session row referencing the user + external identity, with the hashed
    // cookie secret (token_hash) and CSRF secret.
    sqlx::query(
        "INSERT INTO session \
             (user_id, external_identity_id, token_hash, csrf_secret, idle_expiry, absolute_expiry) \
         VALUES ($1, $2, 'sha256-of-cookie', 'csrf-secret', now() + interval '8 hours', now() + interval '7 days')",
    )
    .bind(user_id)
    .bind(ext_id)
    .execute(&pool)
    .await
    .expect("session row should be insertable");

    // UNIQUE (token_hash) is enforced.
    let dup_session = sqlx::query(
        "INSERT INTO session (user_id, token_hash, csrf_secret, idle_expiry, absolute_expiry) \
         VALUES ($1, 'sha256-of-cookie', 'csrf2', now() + interval '8 hours', now() + interval '7 days')",
    )
    .bind(user_id)
    .execute(&pool)
    .await;
    assert!(
        dup_session.is_err(),
        "session must enforce UNIQUE (token_hash)"
    );

    // oidc_flow: text `state` PK is the single-use auth-code-flow row. A DELETE
    // ... RETURNING consumes it exactly once, even across instances.
    sqlx::query(
        "INSERT INTO oidc_flow (state, nonce, pkce_verifier, redirect_to, expires_at) \
         VALUES ('state-xyz', 'nonce-1', 'verifier-1', '/', now() + interval '10 minutes')",
    )
    .execute(&pool)
    .await
    .expect("oidc_flow row should be insertable");

    let first: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM oidc_flow WHERE state = $1 AND expires_at > now() \
         RETURNING nonce, pkce_verifier",
    )
    .bind("state-xyz")
    .fetch_optional(&pool)
    .await
    .expect("oidc_flow consume query runs");
    assert_eq!(
        first,
        Some(("nonce-1".to_string(), "verifier-1".to_string())),
        "first consume returns the row"
    );

    let second: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM oidc_flow WHERE state = $1 AND expires_at > now() \
         RETURNING nonce, pkce_verifier",
    )
    .bind("state-xyz")
    .fetch_optional(&pool)
    .await
    .expect("oidc_flow consume query runs");
    assert!(
        second.is_none(),
        "second consume returns nothing (single-use / replay protection)"
    );

    // -----------------------------------------------------------------------
    // Credential forwarding: app_user provenance + validated_credential
    // -----------------------------------------------------------------------

    // A row inserted without auth_source is 'local' (the DEFAULT).
    let auth_source: String =
        sqlx::query_scalar("SELECT auth_source FROM app_user WHERE username = 'oidc-user'")
            .fetch_one(&pool)
            .await
            .expect("read default auth_source");
    assert_eq!(
        auth_source, "local",
        "app_user.auth_source defaults to 'local'"
    );

    // CHECK app_user_local_password_hash_check: a 'local' user with a NULL
    // password_hash is rejected.
    let local_null = sqlx::query(
        "INSERT INTO app_user (username, password_hash, auth_source) \
         VALUES ('local-no-hash', NULL, 'local')",
    )
    .execute(&pool)
    .await;
    assert!(
        local_null.is_err(),
        "a local user with NULL password_hash must violate the CHECK"
    );

    // ... but an upstream-basic user with a NULL password_hash is allowed
    // (no local password), and external_subject is settable.
    sqlx::query(
        "INSERT INTO app_user (username, password_hash, auth_source, external_subject) \
         VALUES ('nexus-user', NULL, 'upstream-basic', 'nexus-user')",
    )
    .execute(&pool)
    .await
    .expect("upstream-basic user with NULL password_hash should be insertable");

    // CHECK app_user_auth_source_check: an unknown auth_source is rejected.
    let bad_source = sqlx::query(
        "INSERT INTO app_user (username, password_hash, auth_source) \
         VALUES ('bad-source', NULL, 'ldap')",
    )
    .execute(&pool)
    .await;
    assert!(
        bad_source.is_err(),
        "an unknown auth_source value must violate the CHECK"
    );

    // A trusted-header realm and its accounts (#506): an account has no
    // local password.
    let realm_id: i64 = sqlx::query_scalar(
        "INSERT INTO auth_realm (kind, name, priority) \
         VALUES ('trusted_header', 'sso-proxy', 90) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("a trusted_header realm is insertable");
    sqlx::query(
        "INSERT INTO app_user (username, password_hash, auth_source, realm_id) \
         VALUES ('proxied@example.com', NULL, 'trusted-header', $1)",
    )
    .bind(realm_id)
    .execute(&pool)
    .await
    .expect("a trusted-header account without a password is insertable");
    let with_password = sqlx::query(
        "INSERT INTO app_user (username, password_hash, auth_source, realm_id) \
         VALUES ('proxied2@example.com', 'x', 'trusted-header', $1)",
    )
    .bind(realm_id)
    .execute(&pool)
    .await;
    assert!(
        with_password.is_err(),
        "a trusted-header account with a password must violate the CHECK"
    );

    // Service accounts (#508): the accounts that exist are users; a service
    // account has the source 'service', no password, invitation or email,
    // belongs to a trusted-header realm or to none, keeps its kind, never
    // holds `admin` and is never linked to an identity.
    let kind: String =
        sqlx::query_scalar("SELECT kind FROM app_user WHERE username = 'proxied@example.com'")
            .fetch_one(&pool)
            .await
            .expect("read the default kind");
    assert_eq!(kind, "user", "app_user.kind defaults to 'user'");
    let service_id: i64 = sqlx::query_scalar(
        "INSERT INTO app_user (username, kind, auth_source, realm_id, description) \
         VALUES ('ci@example.com', 'service', 'service', $1, 'CI') RETURNING id",
    )
    .bind(realm_id)
    .fetch_one(&pool)
    .await
    .expect("a service account of a trusted-header realm is insertable");
    sqlx::query(
        "INSERT INTO app_user (username, kind, auth_source) \
         VALUES ('build@example.com', 'service', 'service')",
    )
    .execute(&pool)
    .await
    .expect("a service account of no realm is insertable");
    let oidc_realm: i64 = sqlx::query_scalar(
        "INSERT INTO auth_realm (kind, name, priority) \
         VALUES ('oidc', 'idp-for-service-accounts', 91) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("an oidc realm is insertable");
    for (what, sql) in [
        (
            "a password",
            "INSERT INTO app_user (username, kind, auth_source, password_hash) \
             VALUES ('svc1@example.com', 'service', 'service', 'x')",
        ),
        (
            "an email",
            "INSERT INTO app_user (username, kind, auth_source, email) \
             VALUES ('svc2@example.com', 'service', 'service', 'svc2@example.com')",
        ),
        (
            "an invitation",
            "INSERT INTO app_user (username, kind, auth_source, invited) \
             VALUES ('svc3@example.com', 'service', 'service', true)",
        ),
        (
            "another source",
            "INSERT INTO app_user (username, kind, auth_source) \
             VALUES ('svc4@example.com', 'service', 'trusted-header')",
        ),
        (
            "a user of the source 'service'",
            "INSERT INTO app_user (username, auth_source) \
             VALUES ('svc5@example.com', 'service')",
        ),
    ] {
        let refused = sqlx::query(sql).execute(&pool).await;
        assert!(refused.is_err(), "a service account with {what} is refused");
    }
    let other_realm = sqlx::query(
        "INSERT INTO app_user (username, kind, auth_source, realm_id) \
         VALUES ('svc6@example.com', 'service', 'service', $1)",
    )
    .bind(oidc_realm)
    .execute(&pool)
    .await;
    assert!(
        other_realm.is_err(),
        "a service account belongs to no realm of another kind"
    );
    let kind_change = sqlx::query(
        "UPDATE app_user SET kind = 'user', auth_source = 'trusted-header' WHERE id = $1",
    )
    .bind(service_id)
    .execute(&pool)
    .await;
    assert!(kind_change.is_err(), "a service account stays one");
    let admin = sqlx::query(
        "INSERT INTO user_role (user_id, role_id) \
         SELECT $1, id FROM role WHERE name = 'admin'",
    )
    .bind(service_id)
    .execute(&pool)
    .await;
    assert!(
        admin.is_err(),
        "a service account cannot hold the admin role"
    );
    sqlx::query(
        "INSERT INTO user_role (user_id, role_id) \
         SELECT $1, id FROM role WHERE name = 'writer'",
    )
    .bind(service_id)
    .execute(&pool)
    .await
    .expect("a service account holds other roles");
    let linked = sqlx::query(
        "INSERT INTO external_identity (user_id, issuer, subject) \
         VALUES ($1, 'https://idp.example.com', 'ci')",
    )
    .bind(service_id)
    .execute(&pool)
    .await;
    assert!(
        linked.is_err(),
        "a service account is never linked to an identity"
    );

    // Nor does an account of a trusted-header realm hold `admin` (#547); it
    // holds other roles.
    let proxied_id: i64 =
        sqlx::query_scalar("SELECT id FROM app_user WHERE username = 'proxied@example.com'")
            .fetch_one(&pool)
            .await
            .expect("read the trusted-header account");
    let admin = sqlx::query(
        "INSERT INTO user_role (user_id, role_id) \
         SELECT $1, id FROM role WHERE name = 'admin'",
    )
    .bind(proxied_id)
    .execute(&pool)
    .await;
    assert!(
        admin.is_err(),
        "an account of a trusted-header realm cannot hold the admin role"
    );
    sqlx::query(
        "INSERT INTO user_role (user_id, role_id) \
         SELECT $1, id FROM role WHERE name = 'writer'",
    )
    .bind(proxied_id)
    .execute(&pool)
    .await
    .expect("an account of a trusted-header realm holds other roles");

    // validated_credential round-trips a verdict; the plaintext password is
    // never a column — only the HMAC.
    sqlx::query(
        "INSERT INTO validated_credential \
             (provider_id, username, cred_hmac, verdict, expires_at) \
         VALUES ('upstream-basic', 'nexus-user', 'deadbeefhmac', true, now() + interval '5 minutes')",
    )
    .execute(&pool)
    .await
    .expect("validated_credential row should be insertable");

    // UNIQUE (provider_id, username, cred_hmac) is enforced.
    let dup_vc = sqlx::query(
        "INSERT INTO validated_credential \
             (provider_id, username, cred_hmac, verdict, expires_at) \
         VALUES ('upstream-basic', 'nexus-user', 'deadbeefhmac', false, now() + interval '5 minutes')",
    )
    .execute(&pool)
    .await;
    assert!(
        dup_vc.is_err(),
        "validated_credential must enforce UNIQUE (provider_id, username, cred_hmac)"
    );

    // The expiry sweep deletes only expired rows. Insert an already-expired row,
    // then DELETE ... WHERE expires_at < now() and assert it removes exactly the
    // expired one (the unexpired row above survives).
    sqlx::query(
        "INSERT INTO validated_credential \
             (provider_id, username, cred_hmac, verdict, expires_at) \
         VALUES ('upstream-basic', 'nexus-user', 'expiredhmac', true, now() - interval '1 minute')",
    )
    .execute(&pool)
    .await
    .expect("expired validated_credential row should be insertable");

    let reaped = sqlx::query("DELETE FROM validated_credential WHERE expires_at < now()")
        .execute(&pool)
        .await
        .expect("sweep query runs");
    assert_eq!(
        reaped.rows_affected(),
        1,
        "sweep deletes exactly the one expired validated_credential row"
    );

    let survivors: i64 =
        sqlx::query_scalar("SELECT count(*) FROM validated_credential WHERE expires_at >= now()")
            .fetch_one(&pool)
            .await
            .expect("count surviving rows");
    assert_eq!(
        survivors, 1,
        "the unexpired validated_credential row survives the sweep"
    );

    // -----------------------------------------------------------------------
    // RBAC: the seeded built-in roles and their grants
    // -----------------------------------------------------------------------

    // A grant gives a level: there is no vocabulary of verbs.
    let privilege: Option<String> = sqlx::query_scalar("SELECT to_regclass('privilege')::text")
        .fetch_one(&pool)
        .await
        .expect("look up privilege");
    assert_eq!(privilege, None, "the privilege table is dropped");

    // The level column holds the three levels only.
    let admin_role_id: i64 = sqlx::query_scalar("SELECT id FROM role WHERE name = 'admin'")
        .fetch_one(&pool)
        .await
        .expect("admin role exists");
    for level in ["frobnicate", "admin"] {
        let bad_level = sqlx::query(
            "INSERT INTO repository_privilege (role_id, repository_id, level) VALUES ($1, NULL, $2)",
        )
        .bind(admin_role_id)
        .bind(level)
        .execute(&pool)
        .await;
        assert!(
            bad_level.is_err(),
            "repository_privilege.level must refuse {level:?}"
        );
    }

    // The four built-in roles exist and are flagged builtin = true, and
    // the pre-RBAC `authenticated` role is gone (#499).
    for name in ["admin", "anonymous", "writer", "reader"] {
        let builtin: bool = sqlx::query_scalar("SELECT builtin FROM role WHERE name = $1")
            .bind(name)
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|_| panic!("built-in role `{name}` must exist"));
        assert!(builtin, "role `{name}` must be flagged builtin");
    }
    let roles: i64 = sqlx::query_scalar("SELECT count(*) FROM role")
        .fetch_one(&pool)
        .await
        .expect("count roles");
    assert_eq!(roles, 4, "no other role is seeded");

    // role.name is UNIQUE.
    let dup_role = sqlx::query("INSERT INTO role (name) VALUES ('admin')")
        .execute(&pool)
        .await;
    assert!(dup_role.is_err(), "role.name must be UNIQUE");

    // Seeded grants: admin has none (administration is the role itself);
    // writer has (ANY, write); anonymous has none.
    let admin_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM repository_privilege rp JOIN role r ON r.id = rp.role_id \
         WHERE r.name = 'admin'",
    )
    .fetch_one(&pool)
    .await
    .expect("count admin grants");
    assert_eq!(admin_grants, 0, "the admin role holds no grant");

    // writer (#318): `write` (which includes `read`) on every repository and
    // nothing else: no delete, no admin.
    let writer_grants: Vec<(Option<i64>, Option<i64>, String)> = sqlx::query_as(
        "SELECT rp.repository_id, rp.selector_id, rp.level \
         FROM repository_privilege rp JOIN role r ON r.id = rp.role_id \
         WHERE r.name = 'writer'",
    )
    .fetch_all(&pool)
    .await
    .expect("read writer grants");
    assert_eq!(
        writer_grants,
        vec![(None, None, "write".to_string())],
        "writer role holds (ANY, write) only"
    );

    // reader: `read` on every repository and nothing else.
    let reader_grants: Vec<(Option<i64>, Option<i64>, String)> = sqlx::query_as(
        "SELECT rp.repository_id, rp.selector_id, rp.level \
         FROM repository_privilege rp JOIN role r ON r.id = rp.role_id \
         WHERE r.name = 'reader'",
    )
    .fetch_all(&pool)
    .await
    .expect("read reader grants");
    assert_eq!(
        reader_grants,
        vec![(None, None, "read".to_string())],
        "reader role holds (ANY, read) only"
    );

    let anon_grant_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM repository_privilege rp JOIN role r ON r.id = rp.role_id \
         WHERE r.name = 'anonymous'",
    )
    .fetch_one(&pool)
    .await
    .expect("count anonymous grants");
    assert_eq!(
        anon_grant_count, 0,
        "the anonymous role is seeded without grants"
    );

    // The COALESCE-based unique index allows one grant per (role, ANY,
    // no-selector), whatever its level: a second one must fail.
    let writer_role_id: i64 = sqlx::query_scalar("SELECT id FROM role WHERE name = 'writer'")
        .fetch_one(&pool)
        .await
        .expect("writer role exists");
    let dup_grant = sqlx::query(
        "INSERT INTO repository_privilege (role_id, repository_id, level) VALUES ($1, NULL, 'read')",
    )
    .bind(writer_role_id)
    .execute(&pool)
    .await;
    assert!(
        dup_grant.is_err(),
        "repository_privilege_uq must allow one grant per (role, ANY, no-selector)"
    );

    // Issuer routing is unambiguous among enabled WIF realms, including
    // raw rows that differ only by a trailing slash.
    sqlx::query(
        r#"INSERT INTO auth_realm (kind, name, enabled, priority, config)
           VALUES ('workload_identity', 'wif-one', true, 100,
                   '{"issuer":"https://issuer.example"}'::jsonb)"#,
    )
    .execute(&pool)
    .await
    .expect("first enabled WIF issuer is accepted");
    let duplicate_wif_issuer = sqlx::query(
        r#"INSERT INTO auth_realm (kind, name, enabled, priority, config)
           VALUES ('workload_identity', 'wif-two', true, 110,
                   '{"issuer":"  https://issuer.example/  "}'::jsonb)"#,
    )
    .execute(&pool)
    .await;
    let duplicate_wif_issuer =
        duplicate_wif_issuer.expect_err("enabled WIF issuer must be unique after normalization");
    match duplicate_wif_issuer {
        sqlx::Error::Database(error) => {
            assert_eq!(error.code().as_deref(), Some("23505"));
            assert_eq!(
                error.constraint(),
                Some("auth_realm_enabled_wif_issuer_uq"),
                "the DB index, not only the API pre-check, must reject the duplicate"
            );
        }
        other => panic!("expected unique-constraint error, got {other:?}"),
    }
}

/// 2.0.0's baseline replaced the migrations of 1.x and of the builds before
/// it: a database they created is refused with a message that names the
/// cause (sqlx alone would say "migration 1 was previously applied but has
/// been modified"), and nothing is migrated. An empty database migrates, and
/// one this build migrated migrates again.
#[tokio::test]
async fn a_database_of_an_earlier_build_is_refused() {
    let (server, _container) = server().await;

    let url = fresh_database(&server, "empty").await;
    let pool = forge_db::connect(&url).await.expect("connect");
    forge_db::migrate(&pool)
        .await
        .expect("an empty database migrates");
    forge_db::migrate(&pool)
        .await
        .expect("a database this build migrated migrates again");

    // What an earlier build recorded: version 49 (the last of 1.x and the
    // builds before 2.0.0), or a version 1 of another content.
    for (label, version) in [("v49", 49_i64), ("v1", 1)] {
        let url = fresh_database(&server, label).await;
        let pool = forge_db::connect(&url).await.expect("connect");
        // sqlx's table, as sqlx creates it.
        sqlx::raw_sql(
            "CREATE TABLE _sqlx_migrations (
                 version BIGINT PRIMARY KEY,
                 description TEXT NOT NULL,
                 installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),
                 success BOOLEAN NOT NULL,
                 checksum BYTEA NOT NULL,
                 execution_time BIGINT NOT NULL
             )",
        )
        .execute(&pool)
        .await
        .expect("create _sqlx_migrations");
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
             VALUES ($1, 'from an earlier build', true, sha384('an earlier schema'), 1)",
        )
        .bind(version)
        .execute(&pool)
        .await
        .expect("record a migration of an earlier build");

        let err = forge_db::migrate(&pool)
            .await
            .expect_err("a database of an earlier build is refused");
        let message = err.to_string();
        assert!(
            message.contains("created by Forge 1.x or by a build before 2.0.0")
                && message.contains("needs an empty database"),
            "{label}: {message}"
        );
        let migrated: Option<String> = sqlx::query_scalar("SELECT to_regclass('repository')::text")
            .fetch_one(&pool)
            .await
            .expect("look up repository");
        assert_eq!(migrated, None, "{label}: nothing is migrated");
    }
}

/// An import stored before imports read the formats' protocols (0007): its
/// rows, its items and its sealed password come through the rename, and a
/// scan that walked Nexus' REST API starts over.
#[tokio::test]
async fn an_import_of_a_nexus_repository_survives_the_rename() {
    let (server, _container) = server().await;
    let url = fresh_database(&server, "import_rename").await;
    let pool = forge_db::connect(&url).await.expect("connect");
    sqlx::migrate!("../../migrations")
        .run_to(6, &pool)
        .await
        .expect("migrate to 0006");

    let nuget = repository_dao::insert_repository(&pool, NewRepository::hosted("nuget-internal"))
        .await
        .unwrap();
    let images = repository_dao::insert_repository(
        &pool,
        NewRepository {
            format: "docker".into(),
            ..NewRepository::hosted("images")
        },
    )
    .await
    .unwrap();
    let insert = |repository_id: i64,
                  repository: &'static str,
                  registry: Option<&'static str>,
                  phase: &'static str,
                  listing: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO nexus_import (repository_id, base_url, source_repository, registry_url, \
                     username, state, phase, scan_listing, cursor, nexus_version) \
                 VALUES ($1, 'https://nexus.example.com', $2, $3, 'migrator', 'failed', $4, $5, \
                     'token-1', 'Nexus/3.70.1-02 (OSS)') RETURNING id",
            )
            .bind(repository_id)
            .bind(repository)
            .bind(registry)
            .bind(phase)
            .bind(listing)
            .fetch_one(&pool)
            .await
            .expect("insert an import")
        }
    };
    let scanning = insert(nuget.id, "nuget-hosted", None, "scan", "components").await;
    let copying = insert(
        images.id,
        "docker-hosted",
        Some("https://nexus.example.com:8082"),
        "copy",
        "assets",
    )
    .await;
    sqlx::query(
        "INSERT INTO nexus_import_item (import_id, kind, name, version, source) \
         VALUES ($1, 'component', 'app', '1.0', '{\"assets\": []}')",
    )
    .bind(copying)
    .execute(&pool)
    .await
    .expect("insert an item");
    // The password, sealed as before the rename.
    let envelope = EnvelopeService::new(
        Arc::new(PgKeyStore::new(pool.clone())),
        Arc::new(StaticRootProvider::new(
            "env",
            Algorithm::Aes256Gcm,
            KeyBytes::generate(),
            vec![],
        )),
        EnvelopeServiceConfig::default(),
    );
    let destination = secret_dao::import_destination(
        "https://nexus.example.com",
        Some("https://nexus.example.com:8082"),
    );
    let sealed = envelope
        .seal(
            &PlaintextSecret::from("nexus-secret".to_string()),
            AeadBinding {
                table: "nexus_import",
                column: "password_enc",
                row_pk: copying,
                destination: Some(&destination),
            },
        )
        .await
        .expect("seal");
    sqlx::query("UPDATE nexus_import SET password_enc = $2 WHERE id = $1")
        .bind(copying)
        .bind(&sealed)
        .execute(&pool)
        .await
        .expect("store the password");

    forge_db::migrate(&pool).await.expect("migrate the rest");

    let scanned = import_dao::get(&pool, scanning).await.unwrap().unwrap();
    assert_eq!(scanned.url, "https://nexus.example.com");
    assert_eq!(scanned.source_repository.as_deref(), Some("nuget-hosted"));
    assert_eq!(
        scanned.source_server.as_deref(),
        Some("Nexus/3.70.1-02 (OSS)")
    );
    assert_eq!(
        (scanned.scan_listing.as_str(), scanned.cursor.as_deref()),
        ("search", None),
        "the scan starts over"
    );
    assert_eq!((scanned.names, scanned.source_total), (None, None));
    let copied = import_dao::get(&pool, copying).await.unwrap().unwrap();
    assert_eq!(copied.scan_listing, "catalog");
    assert_eq!(copied.phase, "copy");
    assert_eq!(
        copied.registry_url.as_deref(),
        Some("https://nexus.example.com:8082")
    );
    let items = import_dao::list_items(&pool, copying, None, 0, 10)
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].source, serde_json::json!({"assets": []}));
    let password = secret_dao::get_import_password(&pool, &envelope, copying)
        .await
        .expect("the password opens")
        .expect("a password");
    assert_eq!(password.expose_secret(), "nexus-secret");

    // One active import per repository, as before.
    let queued = || NewImport {
        repository_id: nuget.id,
        url: "https://feed.example.com/v3/index.json",
        names: None,
        distribution: None,
        public_key: None,
        username: None,
        on_conflict: "skip",
        concurrency: 4,
        dry_run: false,
        scan_listing: "search",
        source_server: None,
        source_total: Some(3),
        created_by: None,
    };
    import_dao::insert(&pool, queued())
        .await
        .expect("a queued import");
    assert!(import_dao::insert(&pool, queued()).await.is_err());
    let leftovers: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_constraint WHERE conname LIKE 'nexus%') \
              + (SELECT count(*) FROM pg_class WHERE relname LIKE 'nexus%')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        leftovers, 0,
        "no constraint, index or sequence keeps the old name"
    );
}

/// Versions unlisted before `component.unlisted_at` existed (0011) take
/// their `updated_at` (every unlist path set it to that moment), listed ones
/// none; from then on the trigger records each unlisting.
#[tokio::test]
async fn versions_unlisted_before_the_upgrade_count_from_their_last_change() {
    let (server, _container) = server().await;
    let url = fresh_database(&server, "unlisted_at").await;
    let pool = forge_db::connect(&url).await.expect("connect");
    sqlx::migrate!("../../migrations")
        .run_to(7, &pool)
        .await
        .expect("migrate to 0007");

    let repo = repository_dao::insert_repository(&pool, NewRepository::hosted("nuget"))
        .await
        .unwrap();
    let insert = |version: &'static str, listed: bool, changed_days_ago: i32| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO component (repository_id, name, original_id, version, \
                     version_original, listed, created_at, updated_at) \
                 VALUES ($1, 'lib', 'Lib', $2, $2, $3, now() - interval '400 days', \
                     now() - make_interval(days => $4)) RETURNING id",
            )
            .bind(repo.id)
            .bind(version)
            .bind(listed)
            .bind(changed_days_ago)
            .fetch_one(&pool)
            .await
            .expect("insert a version")
        }
    };
    let unlisted = insert("1.0.0", false, 120).await;
    let listed = insert("2.0.0", true, 30).await;

    forge_db::migrate(&pool).await.expect("migrate the rest");

    let row = |id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<
                _,
                (
                    Option<chrono::DateTime<chrono::Utc>>,
                    chrono::DateTime<chrono::Utc>,
                ),
            >("SELECT unlisted_at, updated_at FROM component WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let (unlisted_at, updated_at) = row(unlisted).await;
    assert_eq!(
        unlisted_at,
        Some(updated_at),
        "the last change is the default"
    );
    assert_eq!(row(listed).await.0, None);

    // From now on, the trigger.
    sqlx::query("UPDATE component SET listed = false WHERE id = $1")
        .bind(listed)
        .execute(&pool)
        .await
        .unwrap();
    let (now_unlisted, _) = row(listed).await;
    let age = chrono::Utc::now() - now_unlisted.expect("unlisting records the time");
    assert!(age < chrono::Duration::minutes(5), "{age}");
}

/// A cache filled before `proxy_cached_package` (0022) has its packages' rows
/// after the upgrade, as the triggers write them from then on.
#[tokio::test]
async fn packages_cached_before_the_upgrade_are_listed() {
    let (server, _container) = server().await;
    let url = fresh_database(&server, "cached_package").await;
    let pool = forge_db::connect(&url).await.expect("connect");
    sqlx::migrate!("../../migrations")
        .run_to(21, &pool)
        .await
        .expect("migrate to 0021");
    let insert = "INSERT INTO proxy_cached_version (repository_id, name, version, \
             first_seen_at, listed, confirmed, upstream_missing, not_found, not_found_at) \
         SELECT r.id, v.name, v.version, now() - make_interval(days => v.age), \
             v.listed, v.confirmed, v.missing, v.marked, CASE WHEN v.marked THEN now() END \
         FROM repository r, (VALUES \
             ('all', '1.0.0', 3, true, true, false, false), \
             ('all', '0.9.0', 9, true, true, false, false), \
             ('all', '2.0.0-beta', 2, true, true, false, false), \
             ('all', '2.0.0-beta.1', 1, true, true, false, false), \
             ('marked', '1.0.0', 3, true, true, false, true), \
             ('marked', '2.0.0', 2, true, true, false, false), \
             ('unlisted', '1.0.0', 3, false, true, false, false), \
             ('unconfirmed', '1.0.0', 3, true, false, false, false), \
             ('missing', '1.0.0', 3, true, true, true, false), \
             ('marker', '*', 3, true, true, false, true) \
         ) AS v(name, version, age, listed, confirmed, missing, marked) \
         WHERE r.name = $1";
    let fill = |name: &'static str| {
        let pool = pool.clone();
        async move {
            let mut new = NewRepository::proxy(name);
            new.remote_url = Some("https://upstream.invalid/v3/index.json".into());
            repository_dao::insert_repository(&pool, new).await.unwrap();
            sqlx::query(insert).bind(name).execute(&pool).await.unwrap();
        }
    };
    let rows = |name: &'static str| {
        let pool = pool.clone();
        async move {
            // The ages in days.
            sqlx::query_as::<_, (String, Option<i32>, Option<i32>, Option<i32>, bool)>(
                "SELECT p.name, extract(day FROM now() - stable_since)::int, \
                     extract(day FROM now() - prerelease_since)::int, \
                     extract(day FROM now() - semver2_since)::int, marked \
                 FROM proxy_cached_package p JOIN repository r ON r.id = p.repository_id \
                 WHERE r.name = $1 ORDER BY p.name",
            )
            .bind(name)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    fill("before").await;
    forge_db::migrate(&pool).await.expect("migrate the rest");
    let expected = [
        ("all".to_string(), Some(9), Some(2), Some(1), false),
        ("marked".to_string(), Some(2), None, None, true),
    ];
    assert_eq!(rows("before").await, expected);
    fill("after").await;
    assert_eq!(rows("after").await, expected);
}

/// The built-in `reader` role (0013): every user that was a reader (neither
/// an administrator nor a writer) holds it after the upgrade, and so does an
/// administrator, who stays a reader when an identity provider later takes
/// `admin` away (#792); writers and service accounts do not, and a role an
/// administrator had named `reader` keeps its grants and members under
/// another name.
#[tokio::test]
async fn readers_before_the_upgrade_get_the_reader_role() {
    let (server, _container) = server().await;
    let url = fresh_database(&server, "reader_role").await;
    let pool = forge_db::connect(&url).await.expect("connect");
    sqlx::migrate!("../../migrations")
        .run_to(12, &pool)
        .await
        .expect("migrate to 0012");

    let user = |username: &'static str, kind: &'static str| {
        let pool = pool.clone();
        async move {
            // A user of an identity provider: no password to make up.
            let source = if kind == "service" { "service" } else { "oidc" };
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO app_user (username, kind, auth_source) VALUES ($1, $2, $3) \
                 RETURNING id",
            )
            .bind(username)
            .bind(kind)
            .bind(source)
            .fetch_one(&pool)
            .await
            .expect("insert an account")
        }
    };
    let assign = |user_id: i64, role: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO user_role (user_id, role_id) \
                 SELECT $1, id FROM role WHERE name = $2",
            )
            .bind(user_id)
            .bind(role)
            .execute(&pool)
            .await
            .expect("assign a role");
        }
    };
    let reader = user("reader@example.com", "user").await;
    let writer = user("writer@example.com", "user").await;
    assign(writer, "writer").await;
    let admin = user("admin@example.com", "user").await;
    assign(admin, "admin").await;
    let service = user("ci@example.com", "service").await;
    let custom: i64 = sqlx::query_scalar("INSERT INTO role (name) VALUES ('reader') RETURNING id")
        .fetch_one(&pool)
        .await
        .expect("an administrator's role named reader");
    assign(service, "reader").await;
    // Workload-identity realms name their rules' roles: one names the
    // administrator's `reader` (twice, between other rules), one does not.
    let realm = |name: &'static str, issuer: &'static str, rules: serde_json::Value| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO auth_realm (kind, name, priority, config, updated_at) \
                 VALUES ('workload_identity', $1, \
                         (SELECT coalesce(max(priority), 0) + 10 FROM auth_realm), $2, \
                         '2026-01-01T00:00:00Z') \
                 RETURNING id",
            )
            .bind(name)
            .bind(serde_json::json!({
                "issuer": issuer,
                "allowed_audiences": ["forge"],
                "rules": rules,
            }))
            .fetch_one(&pool)
            .await
            .expect("insert a workload-identity realm")
        }
    };
    let rule = |role: &str, project: &str| {
        serde_json::json!({
            "role": role,
            "conditions": [{ "claim": "project_path", "equals": project }],
        })
    };
    let naming = realm(
        "gitlab",
        "https://gitlab.example.com",
        serde_json::json!([
            rule("reader", "group/a"),
            rule("ci-pub", "group/b"),
            rule(" reader ", "group/c"),
        ]),
    )
    .await;
    let other = realm(
        "github",
        "https://token.actions.githubusercontent.com",
        serde_json::json!([rule("ci-pub", "org/repo")]),
    )
    .await;
    let config = |realm_id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (serde_json::Value, chrono::DateTime<chrono::Utc>)>(
                "SELECT config, updated_at FROM auth_realm WHERE id = $1",
            )
            .bind(realm_id)
            .fetch_one(&pool)
            .await
            .expect("read a realm")
        }
    };
    let (other_before, other_updated) = config(other).await;

    forge_db::migrate(&pool).await.expect("migrate the rest");

    let roles = |user_id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT r.name FROM user_role ur JOIN role r ON r.id = ur.role_id \
                 WHERE ur.user_id = $1 ORDER BY r.name",
            )
            .bind(user_id)
            .fetch_all(&pool)
            .await
            .expect("read roles")
        }
    };
    assert_eq!(roles(reader).await, ["reader"]);
    assert_eq!(roles(writer).await, ["writer"]);
    assert_eq!(roles(admin).await, ["admin", "reader"]);
    // An identity provider's demotion takes `admin` alone: a reader remains.
    assert!(forge_db::authz_dao::sync_admin_role(&pool, admin, false)
        .await
        .expect("demote the administrator"));
    assert_eq!(roles(admin).await, ["reader"]);
    let renamed = format!("reader-{custom}");
    assert_eq!(
        roles(service).await,
        [renamed.as_str()],
        "the service account keeps the renamed role alone"
    );
    let (name, builtin): (String, bool) =
        sqlx::query_as("SELECT name, builtin FROM role WHERE id = $1")
            .bind(custom)
            .fetch_one(&pool)
            .await
            .expect("the custom role is kept");
    assert_eq!((name.as_str(), builtin), (renamed.as_str(), false));
    let builtin: bool = sqlx::query_scalar("SELECT builtin FROM role WHERE name = 'reader'")
        .fetch_one(&pool)
        .await
        .expect("the built-in reader role");
    assert!(builtin);

    // The rules that named the administrator's role name it still, under
    // its new name, in their order; the other rules and realms are unchanged.
    let (rewritten, updated) = config(naming).await;
    let roles: Vec<&str> = rewritten["rules"]
        .as_array()
        .expect("the rules")
        .iter()
        .map(|rule| rule["role"].as_str().expect("a rule's role"))
        .collect();
    assert_eq!(roles, [renamed.as_str(), "ci-pub", renamed.as_str()]);
    assert_eq!(
        rewritten["rules"][1],
        rule("ci-pub", "group/b"),
        "a rule naming another role is kept as it was"
    );
    assert_eq!(
        rewritten["rules"][0]["conditions"],
        rule("reader", "group/a")["conditions"],
        "a rewritten rule keeps its conditions"
    );
    assert_eq!(rewritten["issuer"], "https://gitlab.example.com");
    let before = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap();
    assert!(updated > before, "the rewritten realm records the change");
    assert_eq!(
        config(other).await,
        (other_before, other_updated),
        "a realm whose rules name no `reader` is untouched"
    );
}

/// A Postgres server for one test: a throwaway Postgres 18 container matching
/// docker-compose (db/user/pw = forge), or, with FORGE_TEST_DATABASE_URL (no
/// Docker), that server. Returns the URL of a database on it, and the
/// container to keep alive.
async fn server() -> (String, Option<ContainerAsync<Postgres>>) {
    if let Ok(url) = std::env::var("FORGE_TEST_DATABASE_URL") {
        return (url, None);
    }
    let container = Postgres::default()
        .with_db_name("forge")
        .with_user("forge")
        .with_password("forge")
        .with_name("mirror.gcr.io/library/postgres")
        .with_tag("18")
        .start()
        .await
        .expect("failed to start postgres testcontainer (is Docker running?)");
    let host = container
        .get_host()
        .await
        .expect("failed to get container host");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("failed to get mapped port");
    (
        format!("postgres://forge:forge@{host}:{port}/forge"),
        Some(container),
    )
}

/// Create an empty, uniquely named database next to `admin_url`; return its URL.
async fn fresh_database(admin_url: &str, label: &str) -> String {
    let name = format!("{label}_{}", std::process::id());
    let admin = forge_db::connect(admin_url).await.expect("connect admin");
    // The name is generated here, never user input.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(r#"CREATE DATABASE "{name}""#)))
        .execute(&admin)
        .await
        .expect("create database");
    admin.close().await;
    let (base, _) = admin_url.rsplit_once('/').expect("database url has a path");
    format!("{base}/{name}")
}
