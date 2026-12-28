//! The budget the conversations of an instance share
//! (`proxy.max_metadata_memory_bytes`), when a conversation finds it spent
//! while it holds documents already (#770): it lets them go before it waits,
//! so it waits neither for itself nor for a conversation waiting for it.
//!
//! A scripted format asks for documents of [`DOCUMENT`] bytes, round after
//! round. No test depends on how long anything takes: the metadata timeout
//! is only how long a conversation that waits in vain takes to fail.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use axum::extract::Path;
use axum::routing::get;
use axum::Router;
use forge_cache::Cache;
use forge_core::net::upstream::{UpstreamHttp, UpstreamHttpConfig};
use forge_core::repo::proxy::ProxyRepo;
use forge_core::repo::{RepoError, RepoReadOps};
use forge_core::{Format, FormatError, ParsedUpload, ReadSeek};
use forge_db::repository_dao::{self, NewRepository};
use forge_format_api::{
    Fetch, FetchResult, Fetched, Freshness, Remote, UpstreamAnswer, UpstreamOp, UpstreamStep,
};
use tokio::net::TcpListener;

const KIB: usize = 1024;
/// A document of the upstream.
const DOCUMENT: usize = 16 * KIB;

/// NuGet, whose listing of a package's versions asks for the documents
/// [`Self::rounds`] says, a round at a time, and needs all of them.
struct Scripted {
    nuget: forge_core::format::SpecFormat,
    base: String,
    /// The documents each round asks for.
    rounds: Vec<usize>,
    /// Where every conversation waits for the others, the first time it has
    /// its first round's documents.
    meet: Option<Barrier>,
    /// The packages whose conversation has been there.
    met: Mutex<Vec<String>>,
}

impl Format for Scripted {
    fn id(&self) -> &'static str {
        "nuget"
    }
    fn parse_upload(&self, file: &mut dyn ReadSeek) -> Result<ParsedUpload, FormatError> {
        self.nuget.parse_upload(file)
    }
    fn normalize_version(&self, raw: &str) -> Result<String, FormatError> {
        self.nuget.normalize_version(raw)
    }
    fn compare_versions(&self, a: &str, b: &str) -> std::cmp::Ordering {
        self.nuget.compare_versions(a, b)
    }
    fn lower_id(&self, id: &str) -> String {
        self.nuget.lower_id(id)
    }
    fn validate_id(&self, id: &str) -> Result<(), FormatError> {
        self.nuget.validate_id(id)
    }
    fn upstream(
        &self,
        remote: &Remote,
        op: &UpstreamOp,
        fetched: &[FetchResult],
    ) -> Result<UpstreamStep, FormatError> {
        let id = match op {
            UpstreamOp::Index => {
                return Ok(UpstreamStep::Done(UpstreamAnswer::Index("{}".into())));
            }
            UpstreamOp::Versions(id) => id.to_lowercase(),
            _ => return self.nuget.upstream(remote, op, fetched),
        };
        for fetch in fetched {
            match &fetch.outcome {
                Fetched::Found(body) => assert_eq!(body.len(), DOCUMENT),
                Fetched::NotFound => panic!("{} not found", fetch.fetch.url),
                Fetched::Failed(reason) => {
                    return Ok(UpstreamStep::Done(UpstreamAnswer::Failed(reason.clone())));
                }
            }
        }
        if let Some(meet) = &self.meet {
            if fetched.len() == self.rounds[0] {
                let first = {
                    let mut met = self.met.lock().unwrap();
                    let first = !met.contains(&id);
                    if first {
                        met.push(id.clone());
                    }
                    first
                };
                if first {
                    meet.wait();
                }
            }
        }
        let mut asked = 0;
        for round in &self.rounds {
            if fetched.len() == asked {
                return Ok(UpstreamStep::Fetch(
                    (asked..asked + round)
                        .map(|n| {
                            Fetch::new(format!("{}/doc/{id}/{n}", self.base), Freshness::Metadata)
                        })
                        .collect(),
                ));
            }
            asked += round;
        }
        assert_eq!(fetched.len(), asked);
        Ok(UpstreamStep::Done(UpstreamAnswer::Versions(Some(vec![
            "1.0.0".into(),
        ]))))
    }
}

/// How often each document was asked for.
type Requests = Arc<Mutex<HashMap<String, usize>>>;

/// An upstream answering every `/doc/{id}/{n}` with [`DOCUMENT`] bytes.
async fn upstream() -> (String, Requests) {
    let requests = Requests::default();
    let count = requests.clone();
    let app = Router::new().route(
        "/doc/{id}/{n}",
        get(move |Path((id, n)): Path<(String, String)>| {
            *count
                .lock()
                .unwrap()
                .entry(format!("{id}/{n}"))
                .or_default() += 1;
            async { vec![b'x'; DOCUMENT] }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), requests)
}

struct Proxy {
    px: ProxyRepo,
    repo: String,
    http: UpstreamHttp,
    requests: Requests,
}

/// A proxy whose conversations fetch `rounds` with a budget of `budget`
/// bytes for all of them, `meeting` of them at once.
async fn proxy(rounds: &[usize], budget: usize, meeting: Option<usize>) -> Proxy {
    let pool = common::pool().await;
    let cas = common::cas(&pool).await;
    let (base, requests) = upstream().await;
    let format = Scripted {
        nuget: forge_core::format::SpecFormat::new(Arc::new(forge_format_nuget::Nuget::default())),
        base: base.clone(),
        rounds: rounds.to_vec(),
        meet: meeting.map(Barrier::new),
        met: Mutex::default(),
    };
    let http = UpstreamHttp::new(UpstreamHttpConfig {
        metadata_timeout: Duration::from_secs(3),
        max_metadata_memory_bytes: budget as u64,
        ..Default::default()
    })
    .unwrap();
    let px = ProxyRepo::new(
        pool.clone(),
        Arc::new(format),
        cas,
        Cache::l1_only(4096),
        common::envelope(&pool),
    )
    .with_http(http.clone());
    let repo = format!("proxy{}", common::unique());
    let mut new = NewRepository::proxy(repo.clone());
    new.remote_url = Some(format!("{base}/index.json"));
    repository_dao::insert_repository(&pool, new)
        .await
        .expect("insert proxy repository");
    Proxy {
        px,
        repo,
        http,
        requests,
    }
}

impl Proxy {
    async fn list(&self, id: &str) -> Result<usize, RepoError> {
        let versions = self.px.list_versions(&self.repo, id).await?;
        Ok(versions.len())
    }

    /// Every conversation gave back what it held.
    fn assert_budget_free(&self) {
        let budget = self.http.document_budget();
        assert!(budget.try_hold(budget.bytes()).is_some());
    }

    /// The upstream was asked for each of `documents` documents once: what
    /// was let go was read again from the local cache.
    fn assert_each_downloaded_once(&self, documents: usize) {
        let requests = self.requests.lock().unwrap();
        assert_eq!(requests.len(), documents, "{requests:?}");
        assert!(requests.values().all(|n| *n == 1), "{requests:?}");
    }
}

/// A conversation alone in the instance needs more than the whole budget,
/// its earlier rounds' documents included: it waited for itself.
#[tokio::test]
async fn a_conversation_does_not_wait_for_its_earlier_rounds() {
    let proxy = proxy(&[2, 1], 40 * KIB, None).await;
    assert_eq!(proxy.list("sample.lib").await.unwrap(), 1);
    proxy.assert_each_downloaded_once(3);
    proxy.assert_budget_free();
}

/// The same within one round: a document waited for its siblings.
#[tokio::test]
async fn a_conversation_does_not_wait_for_its_own_round() {
    let proxy = proxy(&[4], 40 * KIB, None).await;
    assert_eq!(proxy.list("sample.lib").await.unwrap(), 1);
    proxy.assert_each_downloaded_once(4);
    proxy.assert_budget_free();
}

/// Two conversations each hold a document, and there is room for no other:
/// each waited for the other's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conversations_do_not_wait_for_each_other() {
    let proxy = proxy(&[1, 1], 40 * KIB, Some(2)).await;
    let (one, two) = tokio::join!(proxy.list("sample.one"), proxy.list("sample.two"));
    assert_eq!((one.unwrap(), two.unwrap()), (1, 1));
    proxy.assert_each_downloaded_once(4);
    proxy.assert_budget_free();
}

/// A conversation that let its documents go and got no room for them fails
/// as an unavailable upstream does (503), and keeps nothing.
#[tokio::test]
async fn a_conversation_that_waits_in_vain_answers_unavailable() {
    let proxy = proxy(&[1, 1], 40 * KIB, None).await;
    let budget = proxy.http.document_budget();
    let other = budget.try_hold(20 * KIB as u64).unwrap();
    match proxy.list("sample.lib").await {
        Err(RepoError::Upstream(reason)) => assert!(
            reason.contains("proxy.max_metadata_memory_bytes"),
            "{reason}"
        ),
        other => panic!("{other:?}"),
    }
    assert!(budget.try_hold(20 * KIB as u64).is_some());
    drop(other);
    assert_eq!(proxy.list("sample.lib").await.unwrap(), 1);
    proxy.assert_budget_free();
}
