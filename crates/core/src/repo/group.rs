//! Group-repository read resolution.
//!
//! A **group** repository has no storage of its own: it federates reads across
//! an ordered list of **member** repositories (hosted or proxy). Members carry a
//! per-group `priority` (unique within the group); the highest priority wins
//! ties. Resolution is **identity-aware**: for a calling [`Principal`] `P`, only
//! members `P` may read (per [`Authz::can_read`]) are visible. In particular a
//! mixed-anonymity group serves an anonymous caller only its `anonymous_read`
//! members, while an authenticated caller sees them all.
//!
//! Semantics:
//! * **Enumeration** ([`list_versions`](RepoReadOps::list_versions)) = the
//!   **union** of the visible members' versions, deduped by normalized version.
//! * **Specific download** ([`resolve_nupkg`](RepoReadOps::resolve_nupkg) /
//!   [`resolve_nuspec`](RepoReadOps::resolve_nuspec)) = the **highest-priority**
//!   visible member that has the exact `(id, version)`.
//! * **Registration / search** merge across visible members, dedup by
//!   `id + version` (registration) / `id` (search), **highest-priority wins**.
//!   Merged versions are ordered by the format's version precedence (so
//!   `1.10.0` sorts after `1.9.0`).
//! * **Prefer hosted** (group `config.prefer_hosted`, default on): once a
//!   package id exists (listed or not) in **any** owning hosted leaf reachable
//!   from the group, proxy members are not consulted for that id at all — for
//!   every caller. Ownership is decided over the whole membership DAG,
//!   independent of the caller's repo grants and package selectors: a caller
//!   who cannot see the hosted copy (an anonymous caller on a mixed-anonymity
//!   group, a selector-scoped token) gets the ordinary not-found answer, never
//!   the public substitute. Search drops proxy hits for owned ids the same
//!   way. An attacker publishing a same-named, higher-versioned package on a
//!   public feed therefore cannot shadow an internal package (dependency
//!   confusion). The check is one batched existence query over the hosted
//!   leaves; a failure of it fails the request (fail closed). The 404 does
//!   tell such a caller that an id the upstream has also exists in a hosted
//!   leaf it cannot read (a documented limitation: the guard cannot both
//!   withhold the public package and look absent).
//! * **Reserved prefixes** (group `config.reserved_prefixes`, e.g. `acme.`):
//!   ids under a reserved prefix never come from a proxy member, whether or
//!   not a hosted member has them yet — prefer-hosted alone cannot protect an
//!   internal name before its first publish (or after its last version is
//!   deleted).
//! * **Owner members** (`group_member.owner`): by default every hosted leaf
//!   owns ids for both guards above. Once a group flags at least one member,
//!   only the flagged members, and the owners of a flagged nested group, do.
//!   A nested group's owners are its own: its flagged members, or every
//!   hosted leaf below it when it flags none. Under prefer-hosted, an id an owner has is then served by
//!   the owners alone: neither a proxy nor another hosted member adds
//!   versions to it. Only owners serve ids under a reserved prefix. Someone
//!   who can push to another hosted member (a scratch or developer feed in
//!   the same group) can then neither publish an internal name the group
//!   serves, nor add a version to an owner's package, nor take a public id
//!   away from its proxy.
//! * **Member scopes** (`group_member.packages`, see [`member_scope`]): a
//!   membership with package patterns (`@fortawesome/*`, `Envisia.*`)
//!   admits only the ids one of them matches. The walk below leaves the
//!   member out for every other id before its ops are called, so the group
//!   never asks it about them: no upstream request, no negative-cache entry.
//!   A scope on a nested group's membership holds for every member below it,
//!   and a scoped member's search hits for other ids are dropped. Scopes only
//!   narrow: the guards above are decided as without them (an owner's ids
//!   outside its scope still keep the proxies out), so a scope never lets a
//!   member serve an id it would not serve without one.
//! * **Nested groups keep their guards**: every group on the way from the
//!   requested group to a leaf applies its own prefer-hosted setting,
//!   reserved prefixes and owners to what its members serve. Reading an inner
//!   group through an outer one is therefore never less protective than
//!   reading it directly, whatever the outer group's settings. A leaf reached
//!   along several paths serves an id if one visible path admits it, also
//!   when another path to the same inner group is guarded.
//! * **Degraded members** — a member that errors (e.g. an unreachable proxy
//!   upstream) is logged and skipped; the group still answers from the
//!   remaining members, so a public-feed outage never breaks restores of
//!   internal packages. A miss is only authoritative if every consulted
//!   member answered: when a member failed and the answer would be empty (no
//!   versions, no registration, no such exact version), the group returns the
//!   error, so clients and downstream proxies retry rather than cache a
//!   not-found. Search errors only when *every* member fails. An offline
//!   hosted member and an offline nested group are such failing members: the
//!   group serves nothing through them (an offline nested group is not
//!   descended into), while an offline proxy still serves what it cached.
//!
//! Groups are **read-only**. A group member **may itself be a group** (nested
//! groups). Resolution first loads each readable group node
//! and edge once, then evaluates package-specific reachability over that compact
//! graph: the [`MemberOpsFactory`] is only ever asked for each selected leaf.
//! Two guards keep this safe even against a cycle injected by a raw DB write:
//!
//! * a **visited-set** (group ids already on the current descent) — a re-visit
//!   is treated as an empty subtree (fail-closed) and logged, never followed;
//! * a **depth bound** (`max_depth`, from `groups.max_nesting_depth`) — descent
//!   past it stops (fail-closed).
//!
//! Identity-aware filtering is applied at **every** level: a member (group or
//! leaf) is descended-into / included only if the principal can read it
//! ([`Authz::can_read`]). The prefer-hosted ownership check above is the one
//! deliberate exception: it only ever *removes* proxy candidates, so it
//! consults every hosted leaf. Being able to read an outer group grants **no**
//! transitive read on an inner member — only a `read` grant on the actual leaf
//! repo does. Priority ordering (higher wins ties) is preserved as a
//! stable pre-order walk. For a concrete package id, selectors are evaluated
//! while walking and a repeated group is expanded only when reached at a
//! strictly shallower depth or under other active guards. A repeated leaf is queried once at its first
//! package-visible sighting. Search also queries each unique leaf once (a
//! local member again for the hits of the final page, a proxy searching its
//! upstream again for more hits, see below) and uses the same
//! package-specific walk to select the highest-priority winner. Members
//! answer search **unenriched** ([`RepoReadOps::search_unenriched`]); the
//! group merges, counts and pages their hits, then enriches only the final
//! page through the member that won each hit, so per-hit manifest reads are
//! bounded by the client's `take`, not by every member's result.
//!
//! ## Search
//! A group pages the merge of its members' hits, so it asks each member for
//! its first hits, not for the client's page, a few members at a time. A
//! local member (hosted, or a proxy searching its cache: an offline one, or
//! for a search without the upstream, like browse's) is asked for the ids
//! of all its hits ([`RepoReadOps::search_ids`]), without their versions or
//! casing: the group merges, counts and pages the ids, then loads the hits
//! of its page alone, each through the member that won it
//! ([`RepoReadOps::search_hits`]). A proxy searching its upstream is asked for
//! its first `skip + take`, rounded up to a power of two
//! (`upstream_window`). While the hits returned do not settle the page (the
//! proxy or the group's guards left some out), the searches that returned
//! the fewest are asked for four times as many, up to `MAX_TAKE`. A wider
//! search that fails, or that answers other hits first (a proxy whose
//! upstream failed answers from its cache), keeps the hits it returned
//! before. A caller or a selector whose filter hides packages has it asked
//! for `MAX_TAKE` at once. A member narrowed by its scope alone (no
//! selector of the caller's on the way) is asked for a window like an
//! unscoped one, without the scope, so its upstream's total stands; the
//! merge then drops its hits outside the scope, and a window none of whose
//! hits the scope admits grows four times like any other, rather than to
//! `MAX_TAKE` at once. A member none of whose scopes can match the query
//! (a `packageid:` query for ids outside them, or patterns that do not
//! compile) has no upstream search at all.
//!
//! The merge serves each id once, from the highest-priority member whose
//! hits include it. The local members' ids come first, ordered by id (all
//! of them, so the group pages through every id its members hold); then
//! the upstream searches' ids, one hit of each search in turn, in the
//! upstreams' (relevance) order. An id keeps the place its first hit gives
//! it, so more hits only add ids after the settled ones: successive pages
//! neither repeat nor skip an id. The count is exact when every member
//! returned all its hits. Otherwise it adds, for each upstream search, the
//! hits past those returned that it reports (up to `MAX_TAKE`), scaled by
//! the share of its returned hits that added an id, and at least one while
//! any upstream search has more hits than it returned, so that paging goes
//! on: an estimate. An id that a higher-priority member ranks past the hits
//! it returned, but a lower-priority one returns, is shown from the
//! lower-priority member's hit; every version that hit lists is served by
//! the group.
//!
//! ## Decoupling from concrete member kinds
//! `forge-core` must not hard-wire how a hosted vs. proxy member is constructed
//! (that needs the S3 client, the cache, the SSRF resolver — all server wiring).
//! [`GroupRepo`] therefore takes a [`MemberOpsFactory`]: given a member
//! [`Repository`] row it returns that member's [`RepoReadOps`]. The server
//! implements it by branching on [`Repository::kind`]; tests implement it with
//! an in-memory map.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use forge_db::model::{RepoKind, Repository};
use forge_db::repository_dao::GroupMembership;
use forge_db::{component_dao, repository_dao};
use sqlx::PgPool;

use crate::auth::authz::Authz;
use crate::auth::principal::Principal;
use crate::authz::{PackageFilter, SelectorPatterns};
use crate::format::Format;
use crate::repo::{
    NupkgLocation, RegistrationEntry, RepoError, RepoReadOps, SearchHit, SearchParams, SearchQuery,
    SearchResult, VersionEntry,
};

/// What a group asks a member about: the filter of the membership's package
/// patterns (`group_member.packages`). Without patterns, every id; with
/// them, the ids one of them matches, as a content selector's includes
/// match them (globs, case-insensitive). Patterns that do not compile (a
/// database write past the admin API) match nothing: the group then asks
/// the member about no id (fail closed).
pub fn member_scope(packages: &[String]) -> PackageFilter {
    if packages.is_empty() {
        return PackageFilter::AllowAll;
    }
    let patterns = SelectorPatterns {
        includes: packages.to_vec(),
        excludes: Vec::new(),
    };
    match patterns.compile() {
        Ok(compiled) => PackageFilter::Selectors(vec![Arc::new(compiled)]),
        Err(e) => {
            tracing::error!(error = %e, "group member package patterns do not compile; the group asks the member about no id");
            PackageFilter::DenyAll
        }
    }
}

/// Builds the [`RepoReadOps`] for one member repository of a group.
///
/// The group resolver itself is format/kind-agnostic; the server wires this to
/// branch on [`Repository::kind`] (hosted → `HostedRepo`, proxy → `ProxyRepo`)
/// while tests supply an in-memory stub. The factory is fallible so a member
/// whose backing wiring is unavailable surfaces as a [`RepoError`] rather than a
/// panic.
pub trait MemberOpsFactory: Send + Sync {
    /// Construct the read ops for a leaf `member` (hosted or proxy). Nested
    /// groups are walked by the resolver itself and never reach the factory, so
    /// implementations should reject a group member (kind == "group").
    fn ops_for(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError>;
}

/// Identity-aware group read resolver.
///
/// Constructed per request with the [`Principal`] in hand so visibility
/// filtering is baked into every method. It reads a group's memberships and
/// the principal's grants once, on its first read of the group, and answers
/// every later read from that graph: make a new resolver for each request,
/// since one kept longer sees no change to either. Implements [`RepoReadOps`] keyed by the
/// **group** repository name; the per-member ops are keyed by each member's own
/// name (resolved from the `group_member` join).
pub struct GroupRepo {
    pool: PgPool,
    principal: Principal,
    factory: Arc<dyn MemberOpsFactory>,
    authz: Authz,
    /// Maximum nesting depth followed when flattening nested groups
    /// (`groups.max_nesting_depth`). Descent past this bound stops, fail-closed.
    max_depth: u32,
    /// Version precedence for merged results. `None` ⇒ string order (tests).
    format: Option<Arc<dyn Format>>,
    /// The graph of each group this resolver was asked about, by the
    /// group's name, built on its first read ([`Self::group_graph`]) and
    /// kept for the resolver's lifetime: a request's reads walk one graph
    /// (#537).
    graphs: tokio::sync::Mutex<HashMap<String, Arc<GroupGraph>>>,
    /// How many members a read that needs every member's answer asks at a
    /// time: one, unless [`Self::members_at_once`].
    members_at_once: usize,
}

/// What one member of a group lists of a package
/// ([`GroupRepo::versions_by_member`]).
#[derive(Debug, Clone)]
pub struct MemberVersions {
    /// The member (a hosted or proxy repository).
    pub repo: Repository,
    /// The versions it lists, ascending.
    pub versions: Vec<VersionEntry>,
}

/// A visible member: its repository row (carrying its own `name`) and the ops to
/// read it, in descending priority order.
struct VisibleMember {
    repo: Repository,
    ops: Arc<dyn RepoReadOps>,
}

/// One readable edge in the compact group graph. The filter is what the
/// caller may read of the member repository, narrowed to the membership's
/// scope ([`member_scope`]); a package is reachable along a path only when
/// every edge filter on that path allows it.
#[derive(Debug, Clone)]
struct GraphMember {
    repo: Repository,
    filter: PackageFilter,
    /// The caller's own selectors narrow the edge: its filter is more than
    /// the membership's scope.
    selected: bool,
}

/// Readable group DAG for one request principal.
///
/// `groups` stores every reachable group adjacency list once, preserving each
/// list's priority order. `leaves` stores every readable leaf once. Package-id
/// walks are memoized because hosted/proxy search may evaluate the same id once
/// per version row.
#[derive(Debug)]
struct GroupGraph {
    root_id: i64,
    max_depth: u32,
    groups: HashMap<i64, Vec<GraphMember>>,
    leaves: Vec<Repository>,
    /// No edge carries a package filter: every leaf is visible for every id.
    unfiltered: bool,
    /// The leaves visible for every id: reached along a path none of whose
    /// edges carries a package filter ([`open_leaves`]).
    open_leaves: HashSet<i64>,
    /// The leaves reached along a path none of whose edges admits nothing
    /// ([`search_reach`]): every other leaf serves no id.
    live_leaves: HashSet<i64>,
    /// The leaves reached along a path one of whose edges the caller's own
    /// selectors narrow ([`search_reach`]).
    selected_leaves: HashSet<i64>,
    /// The dependency-confusion guard of every group reachable from the root
    /// within the depth bound, decided **regardless of the principal**.
    guards: HashMap<i64, GroupGuard>,
    visible_leaf_cache: Mutex<HashMap<String, Arc<VisibleLeaves>>>,
    cycle_logged: AtomicBool,
}

/// One group's dependency-confusion guard: its own options and owners.
#[derive(Debug)]
struct GroupGuard {
    /// The group's `prefer_hosted` option.
    prefer_hosted: bool,
    /// The group's reserved id prefixes (lowercase).
    reserved_prefixes: Vec<String>,
    /// The hosted leaves that own ids in this group: the flagged hosted
    /// members and the owners of flagged nested groups, or every hosted leaf
    /// below the group (nested groups contributing their own owners) when it
    /// flags no member. Proxies never own ids.
    owners: HashSet<i64>,
}

impl GroupGuard {
    /// Whether the lowercase `id` falls under one of the group's reserved
    /// prefixes (only owners serve it).
    fn is_reserved(&self, lower_id: &str) -> bool {
        self.reserved_prefixes
            .iter()
            .any(|prefix| lower_id.starts_with(prefix.as_str()))
    }
}

/// The guard state of one package id for [`GroupGraph::serving_leaves`].
struct IdGuards<'a> {
    /// The id, lowercase.
    lower_id: &'a str,
    /// The prefer-hosted groups one of whose owners has the id.
    owned_in: &'a HashSet<i64>,
}

#[derive(Debug)]
struct VisibleLeaves {
    ordered: Vec<i64>,
    ranks: HashMap<i64, usize>,
}

impl GroupGraph {
    /// Whether `group_id`'s guard restricts `id` to the group's owners: the id
    /// is under one of its reserved prefixes, or the group prefers hosted
    /// packages and one of its owners has the id.
    fn guard_active(&self, group_id: i64, id: &IdGuards<'_>) -> Option<&HashSet<i64>> {
        let guard = self.guards.get(&group_id)?;
        (guard.is_reserved(id.lower_id) || (guard.prefer_hosted && id.owned_in.contains(&group_id)))
            .then_some(&guard.owners)
    }

    /// Whether a prefer-hosted group could take `leaf` out for an id its
    /// owners have, i.e. whether serving it needs the ownership lookup.
    fn may_yield(&self, leaf_id: i64) -> bool {
        self.guards
            .values()
            .any(|guard| guard.prefer_hosted && !guard.owners.contains(&leaf_id))
    }

    /// The prefer-hosted groups whose owners have the id, given the hosted
    /// leaves that have it.
    fn owned_in(&self, having: &HashSet<i64>) -> HashSet<i64> {
        self.guards
            .iter()
            .filter(|(_, guard)| {
                guard.prefer_hosted && guard.owners.iter().any(|leaf| having.contains(leaf))
            })
            .map(|(group_id, _)| *group_id)
            .collect()
    }

    /// Every owning hosted leaf of a prefer-hosted group: what the ownership
    /// lookup has to consult.
    fn prefer_hosted_owners(&self) -> Vec<i64> {
        let mut owners: Vec<i64> = self
            .guards
            .values()
            .filter(|guard| guard.prefer_hosted)
            .flat_map(|guard| guard.owners.iter().copied())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        owners.sort_unstable();
        owners
    }

    /// The leaves that serve `package_id`, in priority order: the visible
    /// leaves ([`Self::visible_leaves`]) that every group on their way from the
    /// root lets through. A group whose guard is active for the id
    /// ([`Self::guard_active`]) lets through only its owners.
    fn serving_leaves(&self, package_id: &str, id: &IdGuards<'_>) -> Vec<i64> {
        // Most ids meet no active guard: then the walk admits every visible
        // leaf, and the memoized visible leaves answer without one.
        if self
            .guards
            .keys()
            .all(|group_id| self.guard_active(*group_id, id).is_none())
        {
            return self.visible_leaves(package_id).ordered.clone();
        }
        let key = crate::format::lower_invariant(package_id);
        let mut path = HashSet::from([self.root_id]);
        let mut best_group_depth = HashMap::from([((self.root_id, Vec::new()), 0)]);
        let mut seen_leaves = HashSet::new();
        let mut out = Vec::new();
        self.walk_visible(
            self.root_id,
            0,
            &key,
            Some(id),
            &mut Vec::new(),
            &mut path,
            &mut best_group_depth,
            &mut seen_leaves,
            &mut out,
        );
        out
    }

    /// Visible leaf ids for `package_id`, in the same package-specific stable
    /// pre-order as the former path-expanding traversal.
    fn visible_leaves(&self, package_id: &str) -> Arc<VisibleLeaves> {
        // Without package filters every id sees the same leaves: one entry
        // serves them all (a group search asks for every id of its members).
        let key = if self.unfiltered {
            String::new()
        } else {
            crate::format::lower_invariant(package_id)
        };
        if let Some(cached) = self
            .visible_leaf_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&key)
            .cloned()
        {
            return cached;
        }

        let mut path = HashSet::new();
        path.insert(self.root_id);
        let mut best_group_depth = HashMap::new();
        best_group_depth.insert((self.root_id, Vec::new()), 0);
        let mut seen_leaves = HashSet::new();
        let mut out = Vec::new();
        self.walk_visible(
            self.root_id,
            0,
            &key,
            None,
            &mut Vec::new(),
            &mut path,
            &mut best_group_depth,
            &mut seen_leaves,
            &mut out,
        );

        let ranks = out
            .iter()
            .enumerate()
            .map(|(rank, leaf_id)| (*leaf_id, rank))
            .collect();
        let out = Arc::new(VisibleLeaves {
            ordered: out,
            ranks,
        });
        self.visible_leaf_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key, out.clone());
        out
    }

    /// Pre-order walk of the visible leaves below `group_id`. With `guards`,
    /// a leaf is only emitted if the owner set of every group on the path
    /// whose guard is active for the id (`required`, by group id) contains
    /// it; a leaf left out is not marked seen, so another path may still
    /// admit it. For the same reason a group already walked is walked again
    /// when reached under other active guards: a diamond's unguarded path
    /// must not be skipped because a guarded one reached the group first. An
    /// offline nested group is emitted as a leaf whatever the guards: it
    /// serves nothing, it only makes a miss non-authoritative.
    #[allow(clippy::too_many_arguments)]
    fn walk_visible<'g>(
        &'g self,
        group_id: i64,
        depth: u32,
        package_id: &str,
        guards: Option<&IdGuards<'_>>,
        required: &mut Vec<(i64, &'g HashSet<i64>)>,
        path: &mut HashSet<i64>,
        best_group_depth: &mut HashMap<(i64, Vec<i64>), u32>,
        seen_leaves: &mut HashSet<i64>,
        out: &mut Vec<i64>,
    ) {
        if depth >= self.max_depth {
            return;
        }

        let Some(members) = self.groups.get(&group_id) else {
            return;
        };
        let active = guards.and_then(|id| self.guard_active(group_id, id));
        if let Some(owners) = active {
            required.push((group_id, owners));
        }
        for member in members {
            if !member.filter.allows(package_id) {
                continue;
            }

            if is_descended_group(&member.repo) {
                if path.contains(&member.repo.id) {
                    if !self.cycle_logged.swap(true, Ordering::Relaxed) {
                        tracing::error!(
                            cyclic_group_id = member.repo.id,
                            "group membership cycle detected at resolve time; treating subtree as empty (fail-closed)"
                        );
                    }
                    continue;
                }

                let next_depth = depth + 1;
                let mut guarded_by: Vec<i64> = required.iter().map(|(id, _)| *id).collect();
                guarded_by.sort_unstable();
                let visit = (member.repo.id, guarded_by);
                if best_group_depth
                    .get(&visit)
                    .is_some_and(|seen_depth| *seen_depth <= next_depth)
                {
                    continue;
                }
                best_group_depth.insert(visit, next_depth);
                path.insert(member.repo.id);
                self.walk_visible(
                    member.repo.id,
                    next_depth,
                    package_id,
                    guards,
                    required,
                    path,
                    best_group_depth,
                    seen_leaves,
                    out,
                );
                path.remove(&member.repo.id);
            } else if (member.repo.kind() == RepoKind::Group
                || required
                    .iter()
                    .all(|(_, owners)| owners.contains(&member.repo.id)))
                && seen_leaves.insert(member.repo.id)
            {
                out.push(member.repo.id);
            }
        }
        if active.is_some() {
            required.pop();
        }
    }

    fn leaf_rank(&self, package_id: &str, leaf_id: i64) -> Option<usize> {
        self.visible_leaves(package_id).ranks.get(&leaf_id).copied()
    }

    /// Whether no selector of the caller's narrows `leaf` on any way to it:
    /// only the memberships' scopes do, if anything. The group then applies
    /// them to the leaf's search hits itself ([`Self::leaf_rank`]).
    fn scope_only(&self, leaf_id: i64) -> bool {
        !self.selected_leaves.contains(&leaf_id)
    }

    /// Whether `leaf` may serve a hit of `query`: it is reached along a path
    /// that admits some id and, for a query naming exact ids, one of them is
    /// visible through it. Free-text terms may match an upstream package's
    /// description as well as its id, so they rule out no scope.
    fn may_match(&self, leaf_id: i64, query: &SearchQuery) -> bool {
        self.live_leaves.contains(&leaf_id)
            && (query.exact_ids.is_empty()
                || query
                    .exact_ids
                    .iter()
                    .any(|id| self.leaf_rank(id, leaf_id).is_some()))
    }

    fn filter_for_leaf(self: &Arc<Self>, leaf_id: i64) -> PackageFilter {
        // A leaf no selector or scope narrows on some way is visible for
        // every id. Preserve AllowAll so proxies can retain their upstream
        // hit counts and are asked for a window of them, also when another
        // member of the group is scoped.
        if self.open_leaves.contains(&leaf_id) {
            return PackageFilter::AllowAll;
        }
        let graph = self.clone();
        PackageFilter::Predicate(Arc::new(move |package_id| {
            graph
                .visible_leaves(package_id)
                .ranks
                .contains_key(&leaf_id)
        }))
    }
}

impl GroupRepo {
    /// Build a group resolver for `principal` over `pool`, using `factory` to
    /// construct each member's read ops and `authz` to filter members the
    /// principal may read. `max_depth` bounds nested-group descent
    /// (`groups.max_nesting_depth`).
    pub fn new(
        pool: PgPool,
        principal: Principal,
        factory: Arc<dyn MemberOpsFactory>,
        authz: Authz,
        max_depth: u32,
    ) -> Self {
        GroupRepo {
            pool,
            principal,
            factory,
            authz,
            max_depth,
            format: None,
            graphs: tokio::sync::Mutex::new(HashMap::new()),
            members_at_once: 1,
        }
    }

    /// Ask the members for a package's versions and registration a few
    /// ([`MEMBER_SEARCHES`]) at a time, for reads that ask no upstream: the
    /// web UI's package page, from the cache (#837). Without it, as for a
    /// client, the members are asked one after another, so one request holds
    /// at most one upstream conversation at a time.
    pub fn members_at_once(mut self) -> Self {
        self.members_at_once = MEMBER_SEARCHES;
        self
    }

    /// Order merged versions by `format`'s precedence instead of by string.
    pub fn with_format(mut self, format: Arc<dyn Format>) -> Self {
        self.format = Some(format);
        self
    }

    fn compare_versions(&self, a: &str, b: &str) -> std::cmp::Ordering {
        match &self.format {
            Some(format) => format.compare_versions(a, b),
            None => a.cmp(b),
        }
    }

    /// Resolve the group repository row by name, erroring if missing or not a
    /// group.
    async fn group_row(&self, repo: &str) -> Result<Repository, RepoError> {
        let row = repository_dao::find_repository_by_name(&self.pool, repo)
            .await?
            .ok_or_else(|| RepoError::RepoNotFound(repo.to_string()))?;
        if row.kind() != RepoKind::Group {
            return Err(RepoError::WrongKind {
                name: repo.to_string(),
                kind: row.kind.clone(),
            });
        }
        Ok(row)
    }

    /// The compact readable graph of `group` for this principal, built
    /// ([`Self::build_group_graph`]) on the resolver's first read of the
    /// group and shared by the later ones, with the per-id walks it
    /// memoizes. Reads that come in together wait for the one build. A
    /// failed build is not kept: the next read tries again.
    async fn group_graph(&self, group: &str) -> Result<Arc<GroupGraph>, RepoError> {
        let mut graphs = self.graphs.lock().await;
        if let Some(graph) = graphs.get(group) {
            return Ok(graph.clone());
        }
        let graph = self.build_group_graph(group).await?;
        graphs.insert(group.to_string(), graph.clone());
        Ok(graph)
    }

    /// Build the compact readable group graph for this principal.
    ///
    /// Two breadth-first passes over the membership DAG below `group`. Both
    /// reach every group at its minimum depth and respect the configured depth
    /// bound; a global discovery set bounds raw-DB cycles without discarding
    /// diamond edges (package-specific evaluation applies the current-path
    /// cycle guard later). Edges remain in DAO priority order.
    ///
    /// 1. **Structure**, independent of the principal: every group's adjacency
    ///    list is fetched once, following *every* edge, which also yields the
    ///    hosted leaves the prefer-hosted guard consults. A caller's grants
    ///    must not decide whether an internal id is shielded from the proxies,
    ///    and neither do the members' scopes.
    /// 2. **Visibility**: the same walk over the loaded adjacency lists, keeping
    ///    only edges whose member the principal may read, each narrowed to
    ///    the membership's scope.
    async fn build_group_graph(&self, group: &str) -> Result<Arc<GroupGraph>, RepoError> {
        let group_row = self.group_row(group).await?;

        // Pass 1. A group past the depth bound is not expanded: no caller can
        // be served from below it, so its leaves own nothing here either.
        let mut adjacency: HashMap<i64, Vec<GroupMembership>> = HashMap::new();
        let mut group_rows: HashMap<i64, Repository> =
            HashMap::from([(group_row.id, group_row.clone())]);
        let mut queue = VecDeque::from([(group_row.id, 0_u32)]);
        while let Some((group_id, depth)) = queue.pop_front() {
            if depth >= self.max_depth {
                continue;
            }
            let memberships = repository_dao::group_memberships(&self.pool, group_id).await?;
            for membership in &memberships {
                let member = &membership.repo;
                if member.kind() == RepoKind::Group && !group_rows.contains_key(&member.id) {
                    group_rows.insert(member.id, member.clone());
                    queue.push_back((member.id, depth + 1));
                }
            }
            adjacency.insert(group_id, memberships);
        }

        // Every group's own guard. Its owners are decided over the whole
        // structure, never the caller's grants: a caller's grants must not
        // decide whether an internal id is shielded from the proxies.
        let mut owner_sets: HashMap<i64, HashSet<i64>> = HashMap::new();
        let guards = group_rows
            .iter()
            .filter(|(group_id, _)| adjacency.contains_key(group_id))
            .map(|(group_id, row)| {
                let owners =
                    group_owners(*group_id, &adjacency, &mut owner_sets, &mut HashSet::new());
                (
                    *group_id,
                    GroupGuard {
                        prefer_hosted: row.prefer_hosted(),
                        reserved_prefixes: row.reserved_prefixes(),
                        owners,
                    },
                )
            })
            .collect();

        // Pass 2.
        let mut groups = HashMap::new();
        let mut leaves = Vec::new();
        let mut seen_leaves = HashSet::new();
        let mut discovered_groups = HashSet::from([group_row.id]);
        let mut queue = VecDeque::from([(group_row.id, 0_u32)]);
        while let Some((group_id, depth)) = queue.pop_front() {
            if depth >= self.max_depth {
                tracing::error!(
                    group_id,
                    depth,
                    max_depth = self.max_depth,
                    "group nesting depth bound hit; treating subtree as empty (fail-closed)"
                );
                groups.entry(group_id).or_insert_with(Vec::new);
                continue;
            }

            // Pass 1 reached this group no deeper than this pass does, so its
            // adjacency is loaded; a missing entry is treated as empty.
            let rows = adjacency
                .get(&group_id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut members = Vec::with_capacity(rows.len());
            for membership in rows {
                let member = &membership.repo;
                // Reading an outer group grants no transitive read. An edge is
                // absent from this principal's graph unless the member itself
                // passes the repo-level gate.
                if !self.authz.can_read(&self.principal, member).await {
                    continue;
                }
                // What the caller may read of the member, of what the group
                // asks it about.
                let access = self.authz.package_filter(&self.principal, member).await;
                let selected = !matches!(access, PackageFilter::AllowAll);
                let filter = access.intersect(member_scope(&membership.packages));

                // An offline nested group is not descended into: it stands
                // in the graph as one failing member, like an offline hosted
                // one, so nothing below it is served through this group.
                if is_descended_group(member) {
                    if discovered_groups.insert(member.id) {
                        queue.push_back((member.id, depth + 1));
                    }
                } else if seen_leaves.insert(member.id) {
                    leaves.push(member.clone());
                }
                members.push(GraphMember {
                    repo: member.clone(),
                    filter,
                    selected,
                });
            }
            groups.insert(group_id, members);
        }

        let unfiltered = groups
            .values()
            .flatten()
            .all(|member| matches!(member.filter, PackageFilter::AllowAll));
        let open_leaves = open_leaves(group_row.id, &groups, self.max_depth);
        let (live_leaves, selected_leaves) = search_reach(group_row.id, &groups, self.max_depth);
        Ok(Arc::new(GroupGraph {
            root_id: group_row.id,
            max_depth: self.max_depth,
            groups,
            leaves,
            unfiltered,
            open_leaves,
            live_leaves,
            selected_leaves,
            guards,
            visible_leaf_cache: Mutex::new(HashMap::new()),
            cycle_logged: AtomicBool::new(false),
        }))
    }

    /// The read ops of `member`: an offline hosted member, or an offline
    /// nested group (which the graph does not descend into), fails every read
    /// ([`OfflineMember`]); an offline proxy still serves what it cached.
    fn member_ops(&self, member: &Repository) -> Result<Arc<dyn RepoReadOps>, RepoError> {
        if is_offline_member(member) {
            return Ok(Arc::new(OfflineMember(member.name.clone())));
        }
        self.factory.ops_for(member)
    }

    /// The format's canonical (stored) form of a package id — what
    /// `component.name` holds.
    fn lower_id(&self, id: &str) -> String {
        match &self.format {
            Some(format) => format.lower_id(id),
            None => crate::format::lower_invariant(id),
        }
    }

    /// For each of `lower_ids` (canonical ids), the prefer-hosted groups of
    /// the graph one of whose owners has it (present there in any version,
    /// listed or not); ids no such owner has are absent.
    ///
    /// Decided over the owners of every group in the graph
    /// ([`GroupGuard::owners`]), independent of the principal's repo grants
    /// and package selectors, in one batched existence query. An error
    /// propagates: deciding without it could expose an internal id to a
    /// public-feed shadow (fail closed).
    async fn owned_in(
        &self,
        graph: &GroupGraph,
        lower_ids: &[String],
    ) -> Result<HashMap<String, HashSet<i64>>, RepoError> {
        let owners = graph.prefer_hosted_owners();
        if owners.is_empty() || lower_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut having: HashMap<String, HashSet<i64>> = HashMap::new();
        for (repository_id, name) in
            component_dao::repositories_having_names(&self.pool, &owners, lower_ids).await?
        {
            having.entry(name).or_default().insert(repository_id);
        }
        Ok(having
            .into_iter()
            .map(|(name, having)| (name, graph.owned_in(&having)))
            .collect())
    }

    /// The leaf repositories (hosted and proxy) that serve `package_id`
    /// through group `repo` for this caller, highest priority first: the
    /// members [`RepoReadOps`] reads it from, after every group's guards
    /// (see [`Self::serving_members_for_id`]).
    pub async fn serving_leaves(
        &self,
        repo: &str,
        package_id: &str,
    ) -> Result<Vec<Repository>, RepoError> {
        let graph = self.group_graph(repo).await?;
        Ok(self
            .serving_members_for_id(&graph, package_id)
            .await?
            .into_iter()
            .map(|member| member.repo)
            .collect())
    }

    /// The versions each serving member lists of `id`, highest priority
    /// first, of the members that answered: what
    /// [`RepoReadOps::list_versions`] merges ([`Self::merge_versions`]), with
    /// who has what. Fails as it does.
    pub async fn versions_by_member(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<MemberVersions>, RepoError> {
        let graph = self.group_graph(repo).await?;
        let members = self.serving_members_for_id(&graph, id).await?;
        let answers = in_member_order(
            self.members_at_once,
            members
                .iter()
                .map(|m| m.ops.list_versions(&m.repo.name, id))
                .collect(),
        )
        .await;
        let mut listed = Vec::with_capacity(members.len());
        let mut failures = MemberFailures::default();
        for (m, answer) in members.iter().zip(answers) {
            match answer {
                Ok(versions) => {
                    failures.ok();
                    listed.push(MemberVersions {
                        repo: m.repo.clone(),
                        versions,
                    });
                }
                Err(e) => failures.failed(&m.repo.name, e),
            }
        }
        failures.into_merged_result(listed.iter().all(|m| m.versions.is_empty()))?;
        Ok(listed)
    }

    /// The union of the members' versions, ascending, deduplicated by
    /// normalized version: the first member listing one (the one with the
    /// highest priority) decides its casing and the rest of its entry.
    pub fn merge_versions(&self, members: &[MemberVersions]) -> Vec<VersionEntry> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut merged: Vec<VersionEntry> = Vec::new();
        for entry in members.iter().flat_map(|m| &m.versions) {
            if seen.insert(&entry.version) {
                merged.push(entry.clone());
            }
        }
        merged.sort_by(|a, b| self.compare_versions(&a.version, &b.version));
        merged
    }

    /// The members' registrations of `id` merged, deduplicated by version,
    /// the highest-priority member's entry winning; `dated`: their
    /// [`RepoReadOps::dated_registration`]s.
    async fn merged_registration(
        &self,
        repo: &str,
        id: &str,
        dated: bool,
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        let graph = self.group_graph(repo).await?;
        let members = self.serving_members_for_id(&graph, id).await?;

        let answers = in_member_order(
            self.members_at_once,
            members
                .iter()
                .map(|m| {
                    if dated {
                        m.ops.dated_registration(&m.repo.name, id)
                    } else {
                        m.ops.registration(&m.repo.name, id)
                    }
                })
                .collect(),
        )
        .await;

        // Merge, dedup by version (id is fixed here), highest-priority wins.
        let mut seen: HashSet<String> = HashSet::new();
        let mut merged: Vec<RegistrationEntry> = Vec::new();
        let mut failures = MemberFailures::default();
        for (m, entries) in members.iter().zip(answers) {
            match entries {
                Ok(entries) => {
                    failures.ok();
                    for entry in entries {
                        if seen.insert(entry.version.clone()) {
                            merged.push(entry);
                        }
                    }
                }
                Err(e) => failures.failed(&m.repo.name, e),
            }
        }
        failures.into_merged_result(merged.is_empty())?;
        merged.sort_by(|a, b| self.compare_versions(&a.version, &b.version));
        Ok(merged)
    }

    /// The members allowed to serve `package_id`, in priority order: the
    /// visible members that every group on their way lets through
    /// ([`GroupGraph::serving_leaves`]). A group lets only its owners serve an
    /// id under one of its reserved prefixes, and, when it prefers hosted
    /// packages and **any** of its owners has the id
    /// ([`Self::owned_in`]) — whether or not this principal can see that
    /// owner. A caller who cannot is then left with no serving member and gets
    /// the ordinary not-found answer. A lookup failure propagates (fail
    /// closed).
    async fn serving_members_for_id(
        &self,
        graph: &GroupGraph,
        package_id: &str,
    ) -> Result<Vec<VisibleMember>, RepoError> {
        let lower = self.lower_id(package_id);
        let owned_in = if graph
            .visible_leaves(package_id)
            .ordered
            .iter()
            .any(|leaf| graph.may_yield(*leaf))
        {
            self.owned_in(graph, std::slice::from_ref(&lower))
                .await?
                .remove(&lower)
                .unwrap_or_default()
        } else {
            HashSet::new()
        };
        let guards = IdGuards {
            lower_id: &lower,
            owned_in: &owned_in,
        };
        let mut out = Vec::new();
        for leaf_id in graph.serving_leaves(package_id, &guards) {
            let Some(repo) = graph.leaves.iter().find(|repo| repo.id == leaf_id) else {
                continue;
            };
            out.push(VisibleMember {
                repo: repo.clone(),
                ops: self.member_ops(repo)?,
            });
        }
        Ok(out)
    }

    /// The highest-priority serving member's `.nupkg` for the exact
    /// `(id, version)`; for a `HEAD` request (`head`) without counting a
    /// download.
    async fn resolve_nupkg_from_members(
        &self,
        repo: &str,
        id: &str,
        version: &str,
        head: bool,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        let graph = self.group_graph(repo).await?;
        let members = self.serving_members_for_id(&graph, id).await?;
        let mut failures = MemberFailures::default();
        for m in &members {
            let resolved = if head {
                m.ops.resolve_nupkg_head(&m.repo.name, id, version).await
            } else {
                m.ops.resolve_nupkg(&m.repo.name, id, version).await
            };
            match resolved {
                Ok(Some(loc)) => return Ok(Some(loc)),
                Ok(None) => failures.ok(),
                Err(e) => failures.failed(&m.repo.name, e),
            }
        }
        // Not found anywhere reachable: a member failure means "unknown", not
        // "absent" — report it so clients retry instead of caching a miss.
        failures.into_strict_result()?;
        Ok(None)
    }

    /// Merge member search results with the caller's package predicate pushed
    /// through every member wrapper. This keeps selector filtering inside each
    /// production backend's single corpus scan rather than repeatedly
    /// re-running the whole group search for successive filtered pages.
    ///
    /// A local member is asked for its ids, and for the hits of those it won
    /// on the final page ([`Self::page_hits`]). A proxy that searches its
    /// upstream is asked for the leading window of its hits the page needs
    /// ([`upstream_window`]), and for a larger one while the hits it returned
    /// do not settle the page; see the module docs for the order and the
    /// count. Members answer unenriched; only the merged, paged result is
    /// enriched ([`Self::enrich_page`]).
    async fn search_filtered(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &PackageFilter,
    ) -> Result<SearchResult, RepoError> {
        use futures_util::StreamExt;

        let graph = self.group_graph(repo).await?;
        let wanted = params.skip.saturating_add(params.effective_take());
        let query = SearchQuery::parse(&params.q);

        // `member_ops[i]`, `filters[i]`, `scoped[i]`, `matching[i]` and
        // `searches[i]` are for `graph.leaves[i]`.
        let mut member_ops: Vec<Arc<dyn RepoReadOps>> = Vec::with_capacity(graph.leaves.len());
        let mut filters: Vec<PackageFilter> = Vec::with_capacity(graph.leaves.len());
        let mut scoped: Vec<bool> = Vec::with_capacity(graph.leaves.len());
        let mut matching: Vec<bool> = Vec::with_capacity(graph.leaves.len());
        for leaf in &graph.leaves {
            member_ops.push(self.member_ops(leaf)?);
            let leaf_filter = graph.filter_for_leaf(leaf.id).intersect(filter.clone());
            // An upstream search narrowed by scopes alone is asked without
            // them, for a window, so that the proxy reports its upstream's
            // total; the merge keeps only the hits the scopes admit
            // ([`GroupGraph::leaf_rank`]). The caller's own filter is not
            // the graph's, so it keeps the search asking for every hit.
            let scope_only = matches!(filter, PackageFilter::AllowAll)
                && !matches!(leaf_filter, PackageFilter::AllowAll)
                && searches_upstream(params, leaf)
                && graph.scope_only(leaf.id);
            filters.push(if scope_only {
                PackageFilter::AllowAll
            } else {
                leaf_filter
            });
            scoped.push(scope_only);
            matching.push(graph.may_match(leaf.id, &query));
        }
        // The members' reads are independent: a few at a time.
        let reads: Vec<_> = graph
            .leaves
            .iter()
            .zip(member_ops.iter().zip(&filters))
            .zip(&matching)
            .map(|((leaf, (ops, leaf_filter)), matches)| {
                first_search(ops, leaf, params, leaf_filter, wanted, *matches)
            })
            .collect();
        let outcomes: Vec<Result<MemberSearch, RepoError>> = futures_util::stream::iter(reads)
            .buffered(MEMBER_SEARCHES)
            .collect()
            .await;
        let mut searches: Vec<MemberSearch> = Vec::with_capacity(graph.leaves.len());
        let mut failures = MemberFailures::default();
        let mut failed_members = Vec::new();
        for (leaf, outcome) in graph.leaves.iter().zip(outcomes) {
            searches.push(match outcome {
                Ok(search) => {
                    failures.ok();
                    search
                }
                Err(e) => {
                    failures.failed(&leaf.name, e);
                    failed_members.push(leaf.name.clone());
                    MemberSearch::failed(searches_upstream(params, leaf))
                }
            });
        }
        failures.into_result()?;

        let mut owned_in: HashMap<String, HashSet<i64>> = HashMap::new();
        let mut looked_up: HashSet<String> = HashSet::new();
        let merged = loop {
            // The guards of every group on the way, decided against every
            // owner ([`Self::serving_members_for_id`]). Only hits a
            // prefer-hosted group could take out need the ownership lookup.
            let mut lookup = Vec::new();
            for (search, leaf) in searches.iter().zip(&graph.leaves) {
                if !graph.may_yield(leaf.id) {
                    continue;
                }
                for id in &search.ids {
                    // A hit outside the leaf's scope is never served.
                    if graph.leaf_rank(id, leaf.id).is_none() {
                        continue;
                    }
                    let lower = self.lower_id(id);
                    if looked_up.insert(lower.clone()) {
                        lookup.push(lower);
                    }
                }
            }
            owned_in.extend(self.owned_in(&graph, &lookup).await?);

            let merged = self.merge_search(&graph, &searches, &owned_in);
            if merged.settled >= wanted || !searches.iter().any(MemberSearch::growable) {
                break merged;
            }
            // Only the searches whose hits end the settled rounds hold the
            // page back: widen those, then merge again.
            let shortest = searches
                .iter()
                .filter(|search| search.growable())
                .map(|search| search.ids.len())
                .min();
            for (member, search) in searches.iter_mut().enumerate() {
                if !search.growable() || Some(search.ids.len()) != shortest {
                    continue;
                }
                let Some(window) = search.window else {
                    continue;
                };
                // A window the group serves none of (a reserved prefix's
                // hits, say) is likely followed by more such hits. Not so a
                // scoped member's: its scope drops most of its hits, and
                // asking it for all of them is what its window avoids.
                let window = if merged.served[member] == 0 && !scoped[member] {
                    SearchParams::MAX_TAKE
                } else {
                    upstream_window(window.saturating_mul(4))
                };
                let leaf = &graph.leaves[member];
                match search_member(
                    &member_ops[member],
                    leaf,
                    params,
                    Some(window),
                    &filters[member],
                )
                .await
                {
                    Ok(result) if search.extended_by(&result) => {
                        *search = MemberSearch::upstream(Some(window), result)
                    }
                    // A proxy whose upstream search failed answers from its
                    // cache instead, with other hits.
                    Ok(_) => {
                        tracing::warn!(member = %leaf.name, "group search: a member's wider search returned other hits; keeping its first hits");
                        search.stalled = true;
                    }
                    Err(e) => {
                        tracing::warn!(member = %leaf.name, error = %e, "group search: widening a member's upstream search failed; keeping its first hits");
                        search.stalled = true;
                    }
                }
            }
        };

        let total_hits = merged.order.len().saturating_add(merged.unseen);
        let page: Vec<(usize, usize)> = merged
            .order
            .into_iter()
            .skip(params.skip)
            .take(params.effective_take())
            .collect();
        let page = self
            .page_hits(&graph, &member_ops, &mut searches, params, page)
            .await?;
        let hits = self.enrich_page(&graph, &member_ops, page).await;
        Ok(SearchResult {
            total_hits,
            hits,
            failed_members,
        })
    }

    /// The hits of the final page, given as the `(member, position)` of each
    /// id in `searches`: an upstream search's hit as it returned it, a local
    /// member's loaded now ([`RepoReadOps::search_hits`]), one batch per
    /// member, a few members at a time. An id a member no longer finds (its
    /// last matching version was deleted since) is left out. A member that
    /// fails to load its hits fails the search: it answered for those ids a
    /// moment ago, and a page left short would read as the last one.
    async fn page_hits(
        &self,
        graph: &GroupGraph,
        member_ops: &[Arc<dyn RepoReadOps>],
        searches: &mut [MemberSearch],
        params: &SearchParams,
        page: Vec<(usize, usize)>,
    ) -> Result<Vec<RankedHit>, RepoError> {
        use futures_util::{StreamExt, TryStreamExt};

        let mut local: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for &(member, position) in &page {
            if !searches[member].upstream {
                local
                    .entry(member)
                    .or_default()
                    .push(searches[member].ids[position].clone());
            }
        }
        let reads: Vec<_> = local
            .into_iter()
            .map(|(member, ids)| {
                load_hits(
                    &member_ops[member],
                    &graph.leaves[member],
                    params,
                    member,
                    ids,
                )
            })
            .collect();
        let loaded: Vec<(usize, Vec<SearchHit>)> = futures_util::stream::iter(reads)
            .buffered(MEMBER_SEARCHES)
            .try_collect()
            .await?;
        let mut loaded: HashMap<(usize, String), SearchHit> = loaded
            .into_iter()
            .flat_map(|(member, hits)| {
                hits.into_iter()
                    .map(move |hit| ((member, self.lower_id(&hit.original_id)), hit))
            })
            .collect();
        Ok(page
            .into_iter()
            .filter_map(|(member, position)| {
                let search = &mut searches[member];
                let hit = if search.upstream {
                    std::mem::take(&mut search.hits[position])
                } else {
                    loaded.remove(&(member, self.lower_id(&search.ids[position])))?
                };
                Some(RankedHit { member, hit })
            })
            .collect())
    }

    /// Merge the members' search hits: each id once, from the
    /// highest-priority member that serves it among the hits fetched. The
    /// ids of local members come first, by id; then those of the upstream
    /// searches, round-robin in each upstream's order.
    fn merge_search(
        &self,
        graph: &GroupGraph,
        searches: &[MemberSearch],
        owned_in: &HashMap<String, HashSet<i64>>,
    ) -> MergedSearch {
        let no_owner = HashSet::new();
        let mut serving: HashMap<String, HashSet<i64>> = HashMap::new();
        // Per id: the `(rank, member, position)` of its winning hit.
        let mut winners: HashMap<String, (usize, usize, usize)> = HashMap::new();
        // Per member and position: the id of a hit the member serves.
        let mut served: Vec<Vec<Option<String>>> = Vec::with_capacity(searches.len());
        for (member, search) in searches.iter().enumerate() {
            let leaf_id = graph.leaves[member].id;
            let keys = search
                .ids
                .iter()
                .enumerate()
                .map(|(position, id)| {
                    let rank = graph.leaf_rank(id, leaf_id)?;
                    let lower = self.lower_id(id);
                    let leaves = serving.entry(lower.clone()).or_insert_with(|| {
                        let guards = IdGuards {
                            lower_id: &lower,
                            owned_in: owned_in.get(&lower).unwrap_or(&no_owner),
                        };
                        graph.serving_leaves(id, &guards).into_iter().collect()
                    });
                    if !leaves.contains(&leaf_id) {
                        return None;
                    }
                    let key = crate::format::lower_invariant(id);
                    let winner = winners
                        .entry(key.clone())
                        .or_insert((rank, member, position));
                    if rank < winner.0 {
                        *winner = (rank, member, position);
                    }
                    Some(key)
                })
                .collect();
            served.push(keys);
        }

        // Each id in the order it is reached, credited to the member that
        // reached it first.
        let mut order: Vec<&str> = Vec::new();
        let mut reached: HashSet<&str> = HashSet::new();
        let mut credited = vec![0_usize; searches.len()];
        let mut local: Vec<(&str, usize)> = served
            .iter()
            .enumerate()
            .filter(|(member, _)| !searches[*member].upstream)
            .flat_map(|(member, keys)| keys.iter().flatten().map(move |key| (key.as_str(), member)))
            .collect();
        local.sort_unstable();
        for (key, member) in local {
            if reached.insert(key) {
                order.push(key);
                credited[member] += 1;
            }
        }
        // A round is settled once every upstream search that a larger window
        // could extend has returned a hit for it.
        let upstream: Vec<usize> = (0..searches.len())
            .filter(|member| searches[*member].upstream)
            .collect();
        let settled_rounds = upstream
            .iter()
            .filter(|member| searches[**member].growable())
            .map(|member| searches[*member].ids.len())
            .min()
            .unwrap_or(usize::MAX);
        let rounds = upstream
            .iter()
            .map(|member| searches[*member].ids.len())
            .max()
            .unwrap_or(0);
        let mut settled = order.len();
        for round in 0..rounds {
            for &member in &upstream {
                if let Some(Some(key)) = served[member].get(round) {
                    if reached.insert(key) {
                        order.push(key);
                        credited[member] += 1;
                    }
                }
            }
            if round < settled_rounds {
                settled = order.len();
            }
        }

        // A search a larger window could extend has more hits than it
        // returned, as many as its total says, up to the MAX_TAKE the group
        // can reach; as many of those count as the share of its returned
        // hits that added an id.
        let unseen = upstream
            .iter()
            .map(|&member| &searches[member])
            .zip(upstream.iter().map(|&member| credited[member]))
            .filter(|(search, _)| search.incomplete() && !search.ids.is_empty())
            .map(|(search, credited)| {
                let more = search
                    .total
                    .min(SearchParams::MAX_TAKE)
                    .saturating_sub(search.ids.len());
                more.saturating_mul(credited) / search.ids.len()
            })
            .fold(0_usize, usize::saturating_add);
        // A search with more hits than it returned may still add ids, though
        // none of those it returned did: count one past the merged ids, so
        // paging goes on until a larger window shows them.
        let unseen = if upstream.iter().any(|&member| searches[member].incomplete()) {
            unseen.max(1)
        } else {
            unseen
        };

        MergedSearch {
            order: order
                .into_iter()
                .map(|key| {
                    let (_, member, position) = winners[key];
                    (member, position)
                })
                .collect(),
            settled,
            unseen,
            served: served
                .iter()
                .map(|keys| keys.iter().flatten().count())
                .collect(),
        }
    }

    /// Enrich the final search page: each hit through the member that won it,
    /// one batch per member. Members run one after another, each bounding its
    /// own concurrency. A member whose enrichment fails leaves its hits without
    /// metadata rather than failing the search — the same degraded answer as a
    /// failed manifest read; which packages are listed never depends on it.
    async fn enrich_page(
        &self,
        graph: &GroupGraph,
        member_ops: &[Arc<dyn RepoReadOps>],
        page: Vec<RankedHit>,
    ) -> Vec<SearchHit> {
        let mut positions_by_member: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (position, ranked) in page.iter().enumerate() {
            positions_by_member
                .entry(ranked.member)
                .or_default()
                .push(position);
        }
        let mut hits: Vec<SearchHit> = page.into_iter().map(|ranked| ranked.hit).collect();
        for (member, positions) in positions_by_member {
            let leaf = &graph.leaves[member];
            let mut batch: Vec<SearchHit> = positions
                .iter()
                .map(|&position| std::mem::take(&mut hits[position]))
                .collect();
            if let Err(e) = member_ops[member]
                .enrich_search_hits(&leaf.name, &mut batch)
                .await
            {
                tracing::warn!(member = %leaf.name, error = %e, "group search: enriching member hits failed; serving them without metadata");
            }
            for (position, hit) in positions.into_iter().zip(batch) {
                hits[position] = SearchHit {
                    member: Some(leaf.id),
                    ..hit
                };
            }
        }
        hits
    }
}

#[async_trait]
impl RepoReadOps for GroupRepo {
    /// The tags of the first serving member, by priority, that has any: a
    /// tag names a version of the member that set it. A member that fails
    /// is skipped, as for versions.
    async fn tags(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, RepoError> {
        let graph = self.group_graph(repo).await?;
        for m in self.serving_members_for_id(&graph, id).await? {
            match m.ops.tags(&m.repo.name, id).await {
                Ok(tags) if !tags.is_empty() => return Ok(tags),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(group = %repo, member = %m.repo.name, error = %e, "group member tags failed; skipped");
                }
            }
        }
        Ok(std::collections::BTreeMap::new())
    }

    async fn list_versions(&self, repo: &str, id: &str) -> Result<Vec<VersionEntry>, RepoError> {
        Ok(self.merge_versions(&self.versions_by_member(repo, id).await?))
    }

    async fn resolve_nupkg(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        self.resolve_nupkg_from_members(repo, id, version, false)
            .await
    }

    async fn resolve_nupkg_head(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        self.resolve_nupkg_from_members(repo, id, version, true)
            .await
    }

    async fn resolve_nuspec(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        let graph = self.group_graph(repo).await?;
        let members = self.serving_members_for_id(&graph, id).await?;
        let mut failures = MemberFailures::default();
        for m in &members {
            match m.ops.resolve_nuspec(&m.repo.name, id, version).await {
                Ok(Some(bytes)) => return Ok(Some(bytes)),
                Ok(None) => failures.ok(),
                Err(e) => failures.failed(&m.repo.name, e),
            }
        }
        failures.into_strict_result()?;
        Ok(None)
    }

    async fn registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        self.merged_registration(repo, id, false).await
    }

    async fn dated_registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        self.merged_registration(repo, id, true).await
    }

    async fn registration_versions(&self, repo: &str, id: &str) -> Result<Vec<String>, RepoError> {
        let graph = self.group_graph(repo).await?;
        let members = self.serving_members_for_id(&graph, id).await?;
        // The versions `registration` merges: the union over serving members.
        let mut seen: HashSet<String> = HashSet::new();
        let mut merged: Vec<String> = Vec::new();
        let mut failures = MemberFailures::default();
        for m in &members {
            match m.ops.registration_versions(&m.repo.name, id).await {
                Ok(versions) => {
                    failures.ok();
                    merged.extend(versions.into_iter().filter(|v| seen.insert(v.clone())));
                }
                Err(e) => failures.failed(&m.repo.name, e),
            }
        }
        failures.into_merged_result(merged.is_empty())?;
        merged.sort_by(|a, b| self.compare_versions(a, b));
        Ok(merged)
    }

    async fn registration_entries(
        &self,
        repo: &str,
        id: &str,
        versions: &[String],
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        let graph = self.group_graph(repo).await?;
        let members = self.serving_members_for_id(&graph, id).await?;
        // Highest-priority member first, as in `registration`.
        let mut seen: HashSet<String> = HashSet::new();
        let mut merged: Vec<RegistrationEntry> = Vec::new();
        let mut failures = MemberFailures::default();
        for m in &members {
            match m.ops.registration_entries(&m.repo.name, id, versions).await {
                Ok(entries) => {
                    failures.ok();
                    merged.extend(
                        entries
                            .into_iter()
                            .filter(|e| seen.insert(e.version.clone())),
                    );
                }
                Err(e) => failures.failed(&m.repo.name, e),
            }
        }
        failures.into_merged_result(merged.is_empty())?;
        Ok(merged)
    }

    async fn registration_entry(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<RegistrationEntry>, RepoError> {
        let graph = self.group_graph(repo).await?;
        let members = self.serving_members_for_id(&graph, id).await?;
        // Highest-priority serving member that has the exact (id, version),
        // the entry `registration` would keep; a miss is strict like downloads.
        let mut failures = MemberFailures::default();
        for m in &members {
            match m.ops.registration_entry(&m.repo.name, id, version).await {
                Ok(Some(entry)) => return Ok(Some(entry)),
                Ok(None) => failures.ok(),
                Err(e) => failures.failed(&m.repo.name, e),
            }
        }
        failures.into_strict_result()?;
        Ok(None)
    }

    async fn search(&self, repo: &str, params: &SearchParams) -> Result<SearchResult, RepoError> {
        self.search_filtered(repo, params, &PackageFilter::AllowAll)
            .await
    }

    async fn search_with_package_filter(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &PackageFilter,
    ) -> Result<SearchResult, RepoError> {
        self.search_filtered(repo, params, filter).await
    }
}

/// Whether `member` is switched off for maintenance and serves nothing in a
/// group: an offline hosted member or an offline nested group. An offline
/// proxy still serves what it cached.
fn is_offline_member(member: &Repository) -> bool {
    !member.online && member.kind() != RepoKind::Proxy
}

/// Whether a group walk descends into `member`: an online nested group. An
/// offline one is a leaf of the readable graph that fails every read.
fn is_descended_group(member: &Repository) -> bool {
    member.kind() == RepoKind::Group && member.online
}

/// The read ops of an offline hosted or nested group member: every read
/// fails as temporarily unavailable, so the group treats it as a failing
/// member (clients retry rather than cache a miss) instead of serving it.
struct OfflineMember(String);

impl OfflineMember {
    fn error(&self) -> RepoError {
        RepoError::Busy(format!("repository {} is offline", self.0))
    }
}

#[async_trait]
impl RepoReadOps for OfflineMember {
    async fn list_versions(&self, _repo: &str, _id: &str) -> Result<Vec<VersionEntry>, RepoError> {
        Err(self.error())
    }

    async fn resolve_nupkg(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        Err(self.error())
    }

    async fn resolve_nuspec(
        &self,
        _repo: &str,
        _id: &str,
        _version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        Err(self.error())
    }

    async fn registration(
        &self,
        _repo: &str,
        _id: &str,
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        Err(self.error())
    }

    async fn search(&self, _repo: &str, _params: &SearchParams) -> Result<SearchResult, RepoError> {
        Err(self.error())
    }
}

/// The hosted leaves that own ids in `group_id` ([`GroupGuard::owners`]):
/// those of its flagged members, or of all its members when it flags none. A
/// nested group contributes its own owners, so its flags still count when it
/// is read through an outer group. A group already on the current descent
/// (a cycle a raw database write could create) contributes nothing. The
/// members' scopes play no part: they only narrow what a member serves.
fn group_owners(
    group_id: i64,
    adjacency: &HashMap<i64, Vec<GroupMembership>>,
    memo: &mut HashMap<i64, HashSet<i64>>,
    descent: &mut HashSet<i64>,
) -> HashSet<i64> {
    if let Some(owners) = memo.get(&group_id) {
        return owners.clone();
    }
    if !descent.insert(group_id) {
        return HashSet::new();
    }
    let memberships = adjacency
        .get(&group_id)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let flags = memberships.iter().any(|membership| membership.owner);
    let mut owners = HashSet::new();
    for membership in memberships {
        if flags && !membership.owner {
            continue;
        }
        let member = &membership.repo;
        match member.kind() {
            RepoKind::Hosted => {
                owners.insert(member.id);
            }
            RepoKind::Group => {
                owners.extend(group_owners(member.id, adjacency, memo, descent));
            }
            RepoKind::Proxy => {}
        }
    }
    descent.remove(&group_id);
    memo.insert(group_id, owners.clone());
    owners
}

/// The leaves of the readable graph visible for every id
/// ([`GroupGraph::open_leaves`]): those reached from `root_id` within
/// `max_depth` along edges that carry no package filter (no selector of the
/// caller's, no member scope). Every package-specific walk reaches them.
fn open_leaves(
    root_id: i64,
    groups: &HashMap<i64, Vec<GraphMember>>,
    max_depth: u32,
) -> HashSet<i64> {
    let mut open = HashSet::new();
    let mut reached = HashSet::from([root_id]);
    let mut queue = VecDeque::from([(root_id, 0_u32)]);
    while let Some((group_id, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        for member in groups.get(&group_id).map(Vec::as_slice).unwrap_or_default() {
            if !matches!(member.filter, PackageFilter::AllowAll) {
                continue;
            }
            if is_descended_group(&member.repo) {
                if reached.insert(member.repo.id) {
                    queue.push_back((member.repo.id, depth + 1));
                }
            } else {
                open.insert(member.repo.id);
            }
        }
    }
    open
}

/// What a group search needs to know of how its leaves are reached, along
/// the edges of the readable graph from `root_id` within `max_depth`:
///
/// * the **live** leaves, reached along a path none of whose edges admits
///   nothing (patterns that do not compile, a caller who may see no package
///   of the member); every other leaf serves no id;
/// * the **selected** leaves, reached along a live path one of whose edges
///   the caller's own selectors narrow ([`GraphMember::selected`]).
fn search_reach(
    root_id: i64,
    groups: &HashMap<i64, Vec<GraphMember>>,
    max_depth: u32,
) -> (HashSet<i64>, HashSet<i64>) {
    let mut live = HashSet::new();
    let mut selected = HashSet::new();
    // A group is walked once per selection state, at its least depth.
    let mut reached = HashSet::from([(root_id, false)]);
    let mut queue = VecDeque::from([(root_id, false, 0_u32)]);
    while let Some((group_id, on_selected, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        for member in groups.get(&group_id).map(Vec::as_slice).unwrap_or_default() {
            if matches!(member.filter, PackageFilter::DenyAll) {
                continue;
            }
            let on_selected = on_selected || member.selected;
            if is_descended_group(&member.repo) {
                if reached.insert((member.repo.id, on_selected)) {
                    queue.push_back((member.repo.id, on_selected, depth + 1));
                }
            } else {
                live.insert(member.repo.id);
                if on_selected {
                    selected.insert(member.repo.id);
                }
            }
        }
    }
    (live, selected)
}

/// A merged search hit and the index into [`GroupGraph::leaves`] of the
/// `member` that produced it, which later enriches it.
struct RankedHit {
    member: usize,
    hit: SearchHit,
}

/// The smallest window of its hits a group asks of an upstream search.
const MIN_UPSTREAM_WINDOW: usize = 32;

/// The window of an upstream search that covers its first `wanted` hits: the
/// next power of two, at least [`MIN_UPSTREAM_WINDOW`] and at most
/// [`SearchParams::MAX_TAKE`]. The pages of one query therefore ask the same
/// few windows, whose upstream documents the proxy caches, and the slack
/// covers hits the proxy or the group's guards leave out.
fn upstream_window(wanted: usize) -> usize {
    wanted
        .max(MIN_UPSTREAM_WINDOW)
        .checked_next_power_of_two()
        .unwrap_or(usize::MAX)
        .min(SearchParams::MAX_TAKE)
}

/// How many members a group asks at a time in a search, and for a package
/// where [`GroupRepo::members_at_once`].
const MEMBER_SEARCHES: usize = 4;

/// Whether a group search reads `leaf` through its upstream's search: an
/// online proxy, when `params` include the upstream. Every other member,
/// an offline proxy included, is searched locally (its own packages or its
/// cache).
fn searches_upstream(params: &SearchParams, leaf: &Repository) -> bool {
    params.include_upstream && leaf.kind() == RepoKind::Proxy && leaf.online
}

/// A group's first search of one member: a local member's ids, all of them;
/// a proxy searching its upstream for the window `wanted` hits need, unless
/// the member serves no hit of the query (`matches` is false,
/// [`GroupGraph::may_match`]): then its upstream is not asked.
async fn first_search(
    ops: &Arc<dyn RepoReadOps>,
    leaf: &Repository,
    params: &SearchParams,
    filter: &PackageFilter,
    wanted: usize,
    matches: bool,
) -> Result<MemberSearch, RepoError> {
    if !searches_upstream(params, leaf) {
        let ids = ops.search_ids(&leaf.name, params, filter).await?;
        return Ok(MemberSearch::local(ids));
    }
    if !matches {
        return Ok(MemberSearch::failed(true));
    }
    // A filter may hide most of the upstream's hits, and the proxy then
    // counts only those it returns: it is asked for them all. A member
    // narrowed by its scopes alone comes here without them.
    let window = matches!(filter, PackageFilter::AllowAll).then(|| upstream_window(wanted));
    let result = search_member(ops, leaf, params, window, filter).await?;
    Ok(MemberSearch::upstream(window, result))
}

/// The answers of `reads`, one per member and in their order, `at_once` of
/// them asked at a time.
async fn in_member_order<T>(
    at_once: usize,
    reads: Vec<futures_util::future::BoxFuture<'_, T>>,
) -> Vec<T> {
    use futures_util::StreamExt;
    futures_util::stream::iter(reads)
        .buffered(at_once)
        .collect()
        .await
}

/// The hits of `ids` a local `member` won on the final page
/// ([`RepoReadOps::search_hits`]), tagged with the member.
async fn load_hits(
    ops: &Arc<dyn RepoReadOps>,
    leaf: &Repository,
    params: &SearchParams,
    member: usize,
    ids: Vec<String>,
) -> Result<(usize, Vec<SearchHit>), RepoError> {
    let hits = ops.search_hits(&leaf.name, params, &ids).await?;
    Ok((member, hits))
}

/// Search one member's upstream for a group: its first `window` hits, or its
/// first [`SearchParams::MAX_TAKE`] without one.
async fn search_member(
    ops: &Arc<dyn RepoReadOps>,
    leaf: &Repository,
    params: &SearchParams,
    window: Option<usize>,
    filter: &PackageFilter,
) -> Result<SearchResult, RepoError> {
    let params = SearchParams {
        skip: 0,
        take: window.unwrap_or(SearchParams::MAX_TAKE),
        ..params.clone()
    };
    ops.search_unenriched(&leaf.name, &params, filter).await
}

/// One member's hits in a group search.
struct MemberSearch {
    /// The member is a proxy searching its upstream: its hits come in the
    /// upstream's order.
    upstream: bool,
    /// The window of an upstream search the group bounds; `None` when the
    /// member was asked for all its hits, or can be asked for no more.
    window: Option<usize>,
    /// The ids of the member's first hits (a local member's: of all its
    /// hits), in its order.
    ids: Vec<String>,
    /// An upstream search's hits, one per id. A local member's are loaded
    /// for the final page only ([`GroupRepo::page_hits`]).
    hits: Vec<SearchHit>,
    /// The member's total.
    total: usize,
    /// A wider search failed, or answered other hits than these first ones:
    /// the member is asked for no more.
    stalled: bool,
}

impl MemberSearch {
    /// A local member's ids: all of them.
    fn local(ids: Vec<String>) -> Self {
        MemberSearch {
            upstream: false,
            window: None,
            total: ids.len(),
            ids,
            hits: Vec::new(),
            stalled: false,
        }
    }

    /// An upstream search's first hits, for `window`.
    fn upstream(window: Option<usize>, result: SearchResult) -> Self {
        MemberSearch {
            upstream: true,
            window,
            ids: result
                .hits
                .iter()
                .map(|hit| hit.original_id.clone())
                .collect(),
            hits: result.hits,
            total: result.total_hits,
            stalled: false,
        }
    }

    /// A member that failed: it has no hits.
    fn failed(upstream: bool) -> Self {
        MemberSearch {
            upstream,
            window: None,
            ids: Vec::new(),
            hits: Vec::new(),
            total: 0,
            stalled: false,
        }
    }

    /// Whether a larger window would return more hits.
    fn incomplete(&self) -> bool {
        self.window
            .is_some_and(|window| window < SearchParams::MAX_TAKE)
            && self.ids.len() < self.total
    }

    /// Whether the member is to be asked for a larger window.
    fn growable(&self) -> bool {
        self.incomplete() && !self.stalled
    }

    /// Whether `result`, for a larger window, extends the hits returned so
    /// far: the same ids first, in the same order.
    fn extended_by(&self, result: &SearchResult) -> bool {
        result.hits.len() >= self.ids.len()
            && self
                .ids
                .iter()
                .zip(&result.hits)
                .all(|(had, got)| *had == got.original_id)
    }
}

/// The members' hits merged ([`GroupRepo::merge_search`]).
struct MergedSearch {
    /// The `(member, position)` of the hit serving each id, in the group's
    /// order.
    order: Vec<(usize, usize)>,
    /// How many leading entries of `order` no larger window can change.
    settled: usize,
    /// The estimated ids past the hits returned.
    unseen: usize,
    /// Per member: how many of its hits the group serves.
    served: Vec<usize>,
}

/// Tracks member outcomes for one group operation: failing members are
/// logged and skipped while at least one member answered.
#[derive(Default)]
struct MemberFailures {
    succeeded: usize,
    last_error: Option<RepoError>,
}

impl MemberFailures {
    fn ok(&mut self) {
        self.succeeded += 1;
    }

    fn failed(&mut self, member: &str, error: RepoError) {
        tracing::warn!(member, error = %error, "group member failed; continuing with the remaining members");
        self.last_error = Some(error);
    }

    /// Error only when members were consulted and **none** answered.
    fn into_result(self) -> Result<(), RepoError> {
        match (self.succeeded, self.last_error) {
            (0, Some(error)) => Err(error),
            _ => Ok(()),
        }
    }

    /// Error when **any** member failed — for lookups whose miss is only
    /// authoritative if every member answered.
    fn into_strict_result(self) -> Result<(), RepoError> {
        match self.last_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// For a merge across members: an empty merge is a miss, so it is strict
    /// ([`Self::into_strict_result`]); a non-empty one is served from the
    /// members that answered.
    fn into_merged_result(self, merged_is_empty: bool) -> Result<(), RepoError> {
        if merged_is_empty {
            self.into_strict_result()
        } else {
            self.into_result()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_scope_admits_the_ids_its_patterns_match() {
        assert!(matches!(member_scope(&[]), PackageFilter::AllowAll));

        let npm = member_scope(&["@fortawesome/*".into(), "left-pad".into()]);
        assert!(npm.allows("@fortawesome/fontawesome-free"));
        assert!(npm.allows("@fortawesome/react-fontawesome"));
        assert!(npm.allows("left-pad"));
        assert!(!npm.allows("@fortawesome"));
        assert!(!npm.allows("react"));
        assert!(!npm.allows("left-pad-2"));

        // NuGet ids are case-insensitive: so is the match, both ways.
        let nuget = member_scope(&["Envisia.*".into()]);
        assert!(nuget.allows("envisia.lib"));
        assert!(nuget.allows("ENVISIA.Tools.Cli"));
        assert!(!nuget.allows("Newtonsoft.Json"));
    }

    #[test]
    fn a_member_scope_that_does_not_compile_admits_nothing() {
        let broken = member_scope(&["Envisia.[x".into()]);
        assert!(matches!(broken, PackageFilter::DenyAll));
        assert!(!broken.allows("envisia.lib"));
    }
}
