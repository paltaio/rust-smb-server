//! Space shared by files waiting for upload.

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use super::fixture::{MIB, TestBucket, put};
use super::proxy::Proxy;
use super::share::{Rig, reads, wait_until};
use super::uploads::{is_put_of, left, stored, sync};
use super::writes::records;
use crate::s3::cachedir::RecordOp;
use crate::s3::record::Record;
use crate::tests::util::scratch_dir;
use crate::{
    FileTimes, Handle, OpenIntent, OpenOptions, ShareBackend, SmbError, SmbPath, VolumeInfo,
};

fn volume(free: u64) -> VolumeInfo {
    VolumeInfo {
        total_allocation_units: 2048,
        caller_available_allocation_units: free / 4096,
        actual_available_allocation_units: free / 4096,
        ..VolumeInfo::default()
    }
}

async fn start() -> (Rig, bool) {
    let bucket = TestBucket::new().await;
    let proxy = Proxy::start(bucket.gateway.addr).await;
    let mount = std::env::var_os("SMB_TEST_CACHE_VOLUME");
    let cache = match &mount {
        Some(root) => tempfile::tempdir_in(root).unwrap(),
        None => scratch_dir(),
    };
    let rig = Rig::start(bucket, proxy, cache, |b| b.upload_delay(Duration::ZERO)).await;
    if mount.is_some() {
        let info = rig.backend.volume_info().await.unwrap();
        assert_eq!(
            info.total_allocation_units * info.allocation_unit(),
            8 << 20
        );
    }
    (rig, mount.is_some())
}

fn path(name: &str) -> SmbPath {
    name.parse().unwrap()
}

async fn edit(rig: &Rig, name: &str, intent: OpenIntent) -> Box<dyn Handle> {
    let opts = OpenOptions {
        intent,
        write: true,
        ..OpenOptions::default()
    };
    rig.backend.open(&path(name), opts).await.unwrap().0
}

fn fill_volume(root: &std::path::Path) -> fs::File {
    let mut file = fs::File::create(root.join("padding")).unwrap();
    let err = file.write_all(&vec![1; 8 * MIB]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::StorageFull);
    file
}

#[tokio::test]
async fn start_from_full_v0122_cache_and_unlink_oversized() {
    let (rig, mounted) = start().await;
    put(rig.store(), "big", &vec![1; 5 * MIB]).await;
    let big = edit(&rig, "big", OpenIntent::Open).await;
    big.write(0, &vec![2; 2 * MIB]).await.unwrap();
    big.flush().await.unwrap();
    big.close().await.unwrap();
    let id = records(&rig).pop().unwrap().id;
    let (bucket, proxy, cache) = rig.stop().await;
    let reserve = cache.path().join("reserve");
    if reserve.exists() {
        fs::remove_file(&reserve).unwrap();
    }
    let _padding = mounted.then(|| fill_volume(cache.path()));
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.cache_volume = (!mounted).then(|| volume(0));
        b.upload_delay(Duration::ZERO)
    })
    .await;
    assert_eq!(rig.backend.failures().len(), 1, "the base cannot fit");
    assert_eq!(rig.backend.failures()[0].0, "big");
    assert_eq!(fs::metadata(&reserve).map_or(0, |f| f.len()), 0);
    assert_eq!(rig.backend.reserved_bytes(), 0);
    assert!(sync(&rig.backend).await.is_err());
    assert_eq!(reads(&rig.proxy), 0);
    if !mounted {
        let hooks = rig.backend.hooks();
        hooks.disk_full.store(true, SeqCst);
        hooks.record_writes.store(1, SeqCst);
        *hooks.volume.lock().unwrap() = Some(volume(2 << 20));
    }
    rig.backend.unlink(&path("big")).await.unwrap();
    assert!(rig.backend.hooks().record_ops.lock().unwrap().ends_with(&[
        (RecordOp::Remove, id.clone()),
        (RecordOp::Write, id.clone()),
    ]));
    assert!(!rig.cache_dir().join("data").join(id.as_str()).exists());
    assert_eq!(
        fs::read_dir(rig.cache_dir().join("tmp")).unwrap().count(),
        0
    );
    let tomb = fs::read(rig.cache_dir().join("records").join(id.as_str())).unwrap();
    assert!(matches!(Record::decode(&tomb), Ok(Record::Tombstone(_))));
    assert_eq!(fs::metadata(reserve).unwrap().len(), 1 << 20);
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert!(rig.backend.failures().is_empty());
    assert_eq!(reads(&rig.proxy), 0);
}

async fn fill_and_reclaim() -> Rig {
    let (rig, mounted) = start().await;
    for (key, size) in [("large", 3), ("a", 2), ("b", 2)] {
        put(rig.store(), key, &vec![1; size * MIB]).await;
    }
    let large = edit(&rig, "large", OpenIntent::Open).await;
    let a = edit(&rig, "a", OpenIntent::Open).await;
    let b = edit(&rig, "b", OpenIntent::Open).await;
    let new = edit(&rig, "new", OpenIntent::Create).await;
    if mounted {
        fs::write(rig.cache_dir().join("extra"), vec![1; MIB]).unwrap();
    } else {
        *rig.backend.hooks().volume.lock().unwrap() = Some(volume(6 << 20));
    }
    large.write(0, b"x").await.unwrap();
    let (first, second) = tokio::join!(a.write(0, b"a"), b.write(0, b"b"));
    let (winner, loser) = match (first, second) {
        (Ok(1), Err(SmbError::DiskFull)) => ("a", b),
        (Err(SmbError::DiskFull), Ok(1)) => ("b", a),
        results => panic!("only one more base fits: {results:?}"),
    };
    assert!(matches!(
        large.write(5 << 20, b"x").await,
        Err(SmbError::DiskFull)
    ));
    assert!(matches!(
        large.truncate(5 << 20).await,
        Err(SmbError::DiskFull)
    ));
    assert!(matches!(
        new.write(2 << 20, b"x").await,
        Err(SmbError::DiskFull)
    ));
    assert_eq!(large.stat().await.unwrap().end_of_file, 3 << 20);
    assert_eq!(new.stat().await.unwrap().end_of_file, 0);
    large.truncate(1 << 20).await.unwrap();
    loser.write(0, b"y").await.unwrap();
    let padding = mounted.then(|| fill_volume(rig.cache_dir()));
    if !mounted {
        *rig.backend.hooks().volume.lock().unwrap() = Some(volume(0));
    }
    let reserve = rig.cache_dir().join("reserve");
    let before = fs::metadata(&reserve).unwrap().len();
    large.flush().await.unwrap();
    assert!(fs::metadata(&reserve).unwrap().len() < before);
    rig.backend.unlink(&path(winner)).await.unwrap();
    rig.backend.unlink(&path("large")).await.unwrap();
    if let Some(file) = padding {
        file.set_len(0).unwrap();
    } else {
        *rig.backend.hooks().volume.lock().unwrap() = Some(volume(6 << 20));
    }
    new.write(0, b"new").await.unwrap();
    new.close().await.unwrap();
    loser.close().await.unwrap();
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert!(rig.backend.failures().is_empty());
    assert_eq!(rig.backend.reserved_bytes(), 0);
    rig.backend.hold_uploads(true);
    rig
}

#[tokio::test]
async fn shared_cache_reservation_prevents_concurrent_wedge() {
    let rig = fill_and_reclaim().await;
    let next = edit(&rig, "next", OpenIntent::Create).await;
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.data_writes.store(1, SeqCst);
    assert!(matches!(
        next.write(0, &vec![1; MIB]).await,
        Err(SmbError::DiskFull)
    ));
    assert_eq!(next.stat().await.unwrap().end_of_file, 0);
    assert_eq!(rig.backend.reserved_bytes(), 0);
    next.write(5 << 20, b"x").await.unwrap();
    assert!(rig.backend.reserved_bytes() > 0);
    next.truncate(0).await.unwrap();
    assert_eq!(rig.backend.reserved_bytes(), 0);
}

async fn renamed_file(rig: &Rig) -> Box<dyn Handle> {
    put(rig.store(), "before", b"old bytes").await;
    let file = edit(rig, "before", OpenIntent::Open).await;
    file.write(0, b"new").await.unwrap();
    rig.backend
        .rename(&path("before"), &path("after"), false)
        .await
        .unwrap();
    file
}

async fn fail_record_after_store(rig: &Rig) {
    let (stored, resume) = rig.backend.pause_after_store();
    rig.backend.hold_uploads(false);
    tokio::time::timeout(Duration::from_secs(10), stored.notified())
        .await
        .unwrap();
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.record_writes.store(usize::MAX, SeqCst);
    resume.notify_one();
    wait_until("the post-upload record write failed", || {
        hooks.record_writes.load(SeqCst) < usize::MAX
    })
    .await;
}

#[tokio::test]
async fn full_cache_reservation_and_no_reupload_loop() {
    drop(fill_and_reclaim().await);
    let rig = Rig::writable_with(|b| b.upload_delay(Duration::ZERO)).await;
    let file = renamed_file(&rig).await;
    fail_record_after_store(&rig).await;
    let hooks = rig.backend.hooks();
    let put = is_put_of(&rig.bucket.name, "after");
    let id = records(&rig).pop().unwrap().id;
    let data = rig.cache_dir().join("data").join(id.as_str());
    let write = file.write(0, b"x").await;
    let truncate = file.truncate(0).await;
    assert_eq!(fs::read(&data).unwrap(), b"new bytes");
    assert!(matches!(write, Err(SmbError::DiskFull)));
    assert!(matches!(truncate, Err(SmbError::DiskFull)));
    let times = FileTimes {
        last_write_time: Some(123),
        ..FileTimes::default()
    };
    assert!(matches!(
        file.set_times(times).await,
        Err(SmbError::DiskFull)
    ));
    assert!(matches!(
        file.set_attributes(0x20).await,
        Err(SmbError::DiskFull)
    ));
    wait_until("two retries of the stale record", || {
        hooks.record_writes.load(SeqCst) <= usize::MAX - 3
    })
    .await;
    assert_eq!(rig.proxy.count(&put), 1);
    assert_eq!(fs::read(&data).unwrap(), b"new bytes");
    assert_eq!(stored(&rig, "after").await.0, b"new bytes");
    hooks.record_writes.store(0, SeqCst);
    sync(&rig.backend).await.unwrap();
    assert_eq!(rig.proxy.count(&put), 1);
    assert_eq!(left(&rig, "records"), 0);
    assert_eq!(left(&rig, "data"), 0);
    assert_eq!(stored(&rig, "after").await.0, b"new bytes");
    file.write(0, b"NEW").await.unwrap();
    file.close().await.unwrap();
    sync(&rig.backend).await.unwrap();
    assert_eq!(stored(&rig, "after").await.0, b"NEW bytes");
}

#[tokio::test]
async fn a_full_disk_retries_record_removal_without_another_put() {
    let rig = Rig::writable_with(|b| b.upload_delay(Duration::ZERO)).await;
    let file = edit(&rig, "file", OpenIntent::Create).await;
    file.write(0, b"stored").await.unwrap();
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.record_removals.store(usize::MAX, SeqCst);
    rig.backend.hold_uploads(false);
    wait_until("the record removal failed", || {
        hooks.record_removals.load(SeqCst) < usize::MAX
    })
    .await;
    assert!(matches!(file.truncate(0).await, Err(SmbError::DiskFull)));
    hooks.record_writes.store(1, SeqCst);
    assert!(matches!(
        rig.backend.unlink(&path("file")).await,
        Err(SmbError::DiskFull)
    ));
    file.flush().await.unwrap();
    let syncing = sync(&rig.backend);
    tokio::pin!(syncing);
    tokio::select! {
        result = &mut syncing => panic!("sync finished with a stale record: {result:?}"),
        () = wait_until("the removal was retried", || {
            hooks.record_removals.load(SeqCst) <= usize::MAX - 2
        }) => {}
    }
    hooks.record_removals.store(0, SeqCst);
    syncing.await.unwrap();
    assert_eq!(rig.proxy.count(is_put_of(&rig.bucket.name, "file")), 1);
    assert_eq!(left(&rig, "records"), 0);
    assert_eq!(left(&rig, "data"), 0);
    file.close().await.unwrap();
}

#[tokio::test]
async fn restart_with_a_stale_record_preserves_the_uploaded_bytes() {
    let rig = Rig::writable_with(|b| b.upload_delay(Duration::ZERO)).await;
    let file = renamed_file(&rig).await;
    fail_record_after_store(&rig).await;
    let truncate = file.truncate(0).await;
    file.close().await.unwrap();
    let rig = rig.restart_with(|b| b.held_uploads(false)).await;
    sync(&rig.backend).await.unwrap();
    assert_eq!(stored(&rig, "after").await.0, b"new bytes");
    assert!(matches!(truncate, Err(SmbError::DiskFull)));
    assert_eq!(left(&rig, "records"), 0);
}

#[tokio::test]
async fn unlink_reclaims_the_data_of_a_stale_record_on_a_full_disk() {
    let rig = Rig::writable().await;
    renamed_file(&rig).await.close().await.unwrap();
    let rig = rig
        .restart_with(|mut b| {
            b.cache_volume = Some(volume(0));
            b.upload_delay(Duration::ZERO)
        })
        .await;
    fail_record_after_store(&rig).await;
    rig.backend.hold_uploads(true);
    rig.backend.unlink(&path("after")).await.unwrap();
    assert_eq!(left(&rig, "data"), 0);
    assert_eq!(left(&rig, "records"), 0);
    rig.backend.hooks().record_writes.store(0, SeqCst);
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert!(rig.backend.failures().is_empty());
    assert_eq!(rig.proxy.count(is_put_of(&rig.bucket.name, "after")), 1);
}

async fn blocked() -> Rig {
    let rig = Rig::writable().await;
    put(rig.store(), "base", &vec![1; 2 * MIB]).await;
    let file = edit(&rig, "base", OpenIntent::Open).await;
    file.write(0, b"x").await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
    rig.restart_with(|mut b| {
        b.cache_volume = Some(volume(0));
        b.upload_delay(Duration::ZERO)
    })
    .await
}

#[tokio::test]
async fn recovered_base_waits_for_free_blocks_before_fetching() {
    let rig = blocked().await;
    rig.backend.hold_uploads(false);
    wait_until("the worker tried to reserve the missing blocks", || {
        rig.backend.hooks().denials.load(SeqCst) >= 2
    })
    .await;
    assert_eq!(reads(&rig.proxy), 0);
    assert_eq!(rig.backend.failures().len(), 1);
    *rig.backend.hooks().volume.lock().unwrap() = Some(volume(6 << 20));
    wait_until("the base fits again", || rig.backend.failures().is_empty()).await;
    sync(&rig.backend).await.unwrap();
    assert!(reads(&rig.proxy) > 0);
    assert_eq!(rig.backend.reserved_bytes(), 0);
}

#[tokio::test]
async fn a_delete_without_a_tombstone_stays_visible_until_the_worker_deletes_the_object() {
    let rig = blocked().await;
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    #[cfg(unix)]
    {
        hooks.record_writes.store(1, SeqCst);
        hooks.fail_rename_sync.store(true, SeqCst);
        assert!(matches!(
            rig.backend.unlink(&path("base")).await,
            Err(SmbError::Io(_))
        ));
        assert_eq!(records(&rig).len(), 1);
        let file = edit(&rig, "base", OpenIntent::Open).await;
        assert_eq!(file.read(0, 1).await.unwrap(), "x");
        file.close().await.unwrap();
    }
    hooks.record_writes.store(2, SeqCst);
    rig.backend.unlink(&path("base")).await.unwrap();
    assert_eq!(hooks.record_writes.load(SeqCst), 0);
    assert!(records(&rig).is_empty());
    assert_eq!(rig.backend.failures().len(), 1);
    assert_eq!(rig.backend.failures()[0].0, "base");
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert!(rig.backend.failures().is_empty());
    assert!(
        rig.store()
            .head_object("base", super::fixture::foreground())
            .await
            .unwrap_err()
            .is_no_such_key()
    );
}
