//! Re-uploads of a blob the store already holds, against a live versitygw
//! container. Requires Docker (like `s3_tests.rs`).
//!
//! A test binary of its own: the re-uploads make the S3 client retry often,
//! and the SDK's retry quota is shared by every client in the process, so
//! they would leave the S3 calls of the tests next to them without retries.

mod common;

/// Re-uploads of the same body, all told, and how many run at a time.
const REUPLOADS: usize = 200;
const CONCURRENT: usize = 4;

/// Re-uploading a blob versitygw already holds is a dedup hit, every time.
///
/// versitygw answers the conditional PUT of an existing key with `412` before
/// it reads the body, and closes the connection. A client still sending the
/// body then gets `BrokenPipe` instead of the answer, and when every attempt
/// of the SDK lost its connection like that, the put failed: about one
/// re-upload in a hundred, which answered 500 (CI's raw-e2e hit it). Such a
/// put is now settled by HEAD-then-PUT.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reuploads_of_a_stored_blob_are_dedup_hits() {
    let store = common::blob_store().await;
    let n = common::unique();
    let key = format!("test/reupload/{n}");
    // 1 MiB, like the re-upload that failed in raw-e2e: large enough to be
    // still on its way when the 412 comes.
    let mut body = format!("reupload {n} ").into_bytes();
    body.resize(1024 * 1024, 0x5a);
    let tmp = tempfile::NamedTempFile::new().unwrap();
    tokio::fs::write(tmp.path(), &body).await.unwrap();
    assert!(
        store.put_if_absent(&key, tmp.path()).await.unwrap(),
        "the first put uploads"
    );

    let tasks: Vec<_> = (0..CONCURRENT)
        .map(|_| {
            let store = store.clone();
            let key = key.clone();
            let path = tmp.path().to_path_buf();
            tokio::spawn(async move {
                let mut failures = Vec::new();
                for _ in 0..REUPLOADS / CONCURRENT {
                    match store.put_if_absent(&key, &path).await {
                        Ok(uploaded) => assert!(!uploaded, "a re-upload is a dedup hit"),
                        Err(e) => failures.push(e.to_string()),
                    }
                }
                failures
            })
        })
        .collect();
    let mut failures = Vec::new();
    for task in tasks {
        failures.extend(task.await.unwrap());
    }
    assert!(
        failures.is_empty(),
        "{} of {REUPLOADS} re-uploads failed: {failures:#?}",
        failures.len()
    );
}
