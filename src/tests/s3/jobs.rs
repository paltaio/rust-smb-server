use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use tokio::sync::Notify;

use super::fixture::{foreground, put};
use super::moves::{make, path};
use super::proxy::Fault;
use super::share::{Rig, wait_for_requests, wait_until_async};
use super::uploads::{held, is_complete, stored, sync};
use super::writes::create_options;
use crate::{ShareBackend, SmbError};

#[tokio::test]
async fn sparse_jobs_respect_cap_and_do_not_starve_small_work() {
    const LIMIT: u64 = 50_000u64 << 30;
    const PART: u64 = 5 << 20;
    let mut rig = Rig::writable_with(|b| held(b).upload_concurrency(2)).await;
    put(rig.store(), "remove", b"old").await;
    let names = ["a", "b", "c", "d"];
    for name in names {
        let (file, _) = rig
            .backend
            .open(&path(name), create_options(false))
            .await
            .unwrap();
        file.truncate(PART).await.unwrap();
        assert_eq!(file.write(PART, b"x").await.unwrap(), 1);
        if name == "a" {
            let reserved = rig.backend.reserved_bytes();
            for offset in [LIMIT, u64::MAX] {
                let write = file.write(offset, b"y").await;
                assert!(matches!(write, Err(SmbError::DiskFull)), "{write:?}");
            }
            for size in [LIMIT + 1, u64::MAX] {
                let truncate = file.truncate(size).await;
                assert!(matches!(truncate, Err(SmbError::DiskFull)), "{truncate:?}");
            }
            assert_eq!(file.stat().await.unwrap().end_of_file, PART + 1);
            assert_eq!(&file.read(PART, 1).await.unwrap()[..], b"x");
            assert_eq!(rig.backend.reserved_bytes(), reserved);
            assert_eq!(rig.backend.hooks().denials.load(SeqCst), 0);
        }
        file.close().await.unwrap();
    }

    let release = Arc::new(Notify::new());
    let first_part =
        |seen: &super::proxy::Seen| seen.query().split('&').any(|p| p == "partNumber=1");
    rig.proxy
        .inject(first_part, Fault::Hold(release.clone()), names.len());
    rig.backend.hold_uploads(false);
    wait_for_requests(&rig.proxy, 1, first_part).await;

    make(&mut rig, "small", b"new").await;
    rig.backend.unlink(&path("remove")).await.unwrap();
    wait_until_async(
        "small upload and delete during multipart upload",
        async || {
            rig.store().head_object("small", foreground()).await.is_ok()
                && rig
                    .store()
                    .head_object("remove", foreground())
                    .await
                    .is_err_and(|e| e.is_no_such_key())
        },
    )
    .await;
    assert_eq!(stored(&rig, "small").await.0, b"new");
    assert_eq!(rig.proxy.count(first_part), 1);
    assert_eq!(rig.proxy.count(is_complete), 0);

    rig.proxy.clear_rules();
    release.notify_one();
    sync(&rig.backend).await.unwrap();
    assert_eq!(rig.proxy.count(is_complete), names.len());
    for name in names {
        let head = rig.store().head_object(name, foreground()).await.unwrap();
        assert_eq!(head.size, PART + 1);
    }
    assert_eq!(rig.backend.reserved_bytes(), 0);
}
