-- ---------------------------------------------------------------------------
-- proxy_cached_package: one row per package a proxy lists (#839)
--
-- The web UI's package list, and every search of a proxy's cache, need each
-- package's name once, and whether it has a version the search shows. That
-- was a scan of every cached version (`proxy_cached_version`) on each page
-- and keystroke: a proxy of 50,000 packages caches a million versions. This
-- table holds what the scan found out, per package.
--
-- A version is **enumerated** when it is confirmed, listed, not missing
-- upstream, and no package-level marker (`version = '*'`). A package has a row
-- here exactly while one of its versions is enumerated. Whether a search
-- shows a version also depends on the time (the package delay, the
-- not-found TTL) and on the search (prereleases, SemVer 2.0.0), so the row
-- keeps the first sightings those are decided by, not the decision:
--
-- * `stable_since`, `prerelease_since`, `semver2_since`: the earliest
--   `first_seen_at` of the enumerated versions without a not-found marker
--   that are releases, prereleases of SemVer 1.0.0 (`1.0.0-beta`), and
--   prereleases of SemVer 2.0.0 (`1.0.0-beta.1`); NULL when there are none.
-- * `marked`: an enumerated version carries a not-found marker. Its TTL is
--   the reader's to apply, so for such a package the reader looks at the
--   marked versions themselves.
--
-- Triggers keep it, so that every writer does, an instance of an older
-- version still running during an upgrade included. They run once per
-- statement and touch only the packages whose enumerated versions changed.
-- Recording a download, say, changes none.
--
-- `name` compares by bytes, the order a search answers in.
-- ---------------------------------------------------------------------------
CREATE TABLE proxy_cached_package (
    repository_id    bigint      NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
    name             text        COLLATE "C" NOT NULL,
    stable_since     timestamptz NULL,
    prerelease_since timestamptz NULL,
    semver2_since    timestamptz NULL,
    marked           boolean     NOT NULL,
    PRIMARY KEY (repository_id, name)
);

-- What the packages `names` (pairwise with `repositories`) have now.
CREATE FUNCTION proxy_cached_package_now(repositories bigint[], names text[])
RETURNS SETOF proxy_cached_package
LANGUAGE sql STABLE
AS $$
    SELECT v.repository_id,
           v.name,
           min(v.first_seen_at) FILTER (WHERE NOT m.marked AND strpos(v.version, '-') = 0),
           min(v.first_seen_at) FILTER (WHERE NOT m.marked AND strpos(v.version, '-') > 0
                                          AND v.version !~ '-.*[.]'),
           min(v.first_seen_at) FILTER (WHERE NOT m.marked AND strpos(v.version, '-') > 0
                                          AND v.version ~ '-.*[.]'),
           bool_or(m.marked)
    FROM unnest(repositories, names) AS p(repository_id, name)
    JOIN proxy_cached_version v
      ON v.repository_id = p.repository_id AND v.name = p.name
    CROSS JOIN LATERAL (SELECT v.not_found AND v.not_found_at IS NOT NULL AS marked) m
    WHERE v.version <> '*' AND v.confirmed AND v.listed AND NOT v.upstream_missing
    GROUP BY v.repository_id, v.name
$$;

-- Bring the rows of the packages `names` up to date.
--
-- Two transactions may change different versions of one package at once, and
-- neither sees the other's. Each therefore locks the package's row first, in
-- one order, and reads the versions in a later statement: the second one
-- waits for the first, and then sees what it committed (READ COMMITTED takes
-- a snapshot per statement).
CREATE FUNCTION proxy_cached_package_refresh(repositories bigint[], names text[], may_add boolean)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF may_add THEN
        INSERT INTO proxy_cached_package AS p (repository_id, name, marked)
        SELECT DISTINCT c.repository_id, c.name COLLATE "C", false
        FROM unnest(repositories, names) AS c(repository_id, name)
        ORDER BY 1, 2
        ON CONFLICT (repository_id, name) DO UPDATE SET marked = p.marked;
    ELSE
        -- Nothing was added: a package without a row has none to change. (The
        -- repository itself may be being deleted, so none may be inserted.)
        PERFORM 1
        FROM proxy_cached_package p
        JOIN (SELECT DISTINCT * FROM unnest(repositories, names)) AS c(repository_id, name)
          ON p.repository_id = c.repository_id AND p.name = c.name COLLATE "C"
        ORDER BY p.repository_id, p.name
        FOR UPDATE OF p;
    END IF;

    UPDATE proxy_cached_package p
    SET stable_since = n.stable_since,
        prerelease_since = n.prerelease_since,
        semver2_since = n.semver2_since,
        marked = n.marked
    FROM proxy_cached_package_now(repositories, names) n
    WHERE p.repository_id = n.repository_id AND p.name = n.name
      AND (p.stable_since, p.prerelease_since, p.semver2_since, p.marked)
          IS DISTINCT FROM (n.stable_since, n.prerelease_since, n.semver2_since, n.marked);

    DELETE FROM proxy_cached_package p
    USING unnest(repositories, names) AS c(repository_id, name)
    WHERE p.repository_id = c.repository_id AND p.name = c.name COLLATE "C"
      AND NOT EXISTS (
          SELECT 1 FROM proxy_cached_version v
          WHERE v.repository_id = c.repository_id AND v.name = c.name
            AND v.version <> '*' AND v.confirmed AND v.listed AND NOT v.upstream_missing
      );
END;
$$;

CREATE FUNCTION proxy_cached_package_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    repositories bigint[];
    names        text[];
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT array_agg(repository_id), array_agg(name) INTO repositories, names
        FROM (
            SELECT DISTINCT repository_id, name FROM new_rows
            WHERE version <> '*' AND confirmed AND listed AND NOT upstream_missing
        ) c;
    ELSIF TG_OP = 'DELETE' THEN
        SELECT array_agg(repository_id), array_agg(name) INTO repositories, names
        FROM (
            SELECT DISTINCT repository_id, name FROM old_rows
            WHERE version <> '*' AND confirmed AND listed AND NOT upstream_missing
        ) c;
    ELSE
        -- A version enumerated alike before and after is there twice, one
        -- that changed once, or once each way. Not a join of the two tables:
        -- its plan is kept from a statement that changed one version, and
        -- would compare each row with each in one that changes a repository's.
        SELECT array_agg(repository_id), array_agg(name) INTO repositories, names
        FROM (
            SELECT DISTINCT repository_id, name
            FROM (
                SELECT id, repository_id, name, first_seen_at,
                       not_found AND not_found_at IS NOT NULL AS marked
                FROM old_rows
                WHERE version <> '*' AND confirmed AND listed AND NOT upstream_missing
                UNION ALL
                SELECT id, repository_id, name, first_seen_at,
                       not_found AND not_found_at IS NOT NULL
                FROM new_rows
                WHERE version <> '*' AND confirmed AND listed AND NOT upstream_missing
            ) v
            GROUP BY id, repository_id, name, first_seen_at, marked
            HAVING count(*) = 1
        ) c;
    END IF;
    IF repositories IS NOT NULL THEN
        PERFORM proxy_cached_package_refresh(repositories, names, TG_OP <> 'DELETE');
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER proxy_cached_package_insert
    AFTER INSERT ON proxy_cached_version
    REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION proxy_cached_package_changed();
CREATE TRIGGER proxy_cached_package_update
    AFTER UPDATE ON proxy_cached_version
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION proxy_cached_package_changed();
CREATE TRIGGER proxy_cached_package_delete
    AFTER DELETE ON proxy_cached_version
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION proxy_cached_package_changed();

-- The packages cached so far. The triggers above lock the table against
-- writers until this migration commits, so none is missed. Sorting a million
-- versions on disk would take longer than the rest of it.
SET LOCAL work_mem = '256MB';
INSERT INTO proxy_cached_package
SELECT repository_id, name,
       min(first_seen_at) FILTER (WHERE NOT marked AND strpos(version, '-') = 0),
       min(first_seen_at) FILTER (WHERE NOT marked AND strpos(version, '-') > 0
                                    AND version !~ '-.*[.]'),
       min(first_seen_at) FILTER (WHERE NOT marked AND strpos(version, '-') > 0
                                    AND version ~ '-.*[.]'),
       bool_or(marked)
FROM (
    SELECT repository_id, name, version, first_seen_at,
           not_found AND not_found_at IS NOT NULL AS marked
    FROM proxy_cached_version
    WHERE version <> '*' AND confirmed AND listed AND NOT upstream_missing
) v
GROUP BY repository_id, name;
ANALYZE proxy_cached_package;
