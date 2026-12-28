//! Space shared by files waiting for upload.

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use super::fixture::{MIB, TestBucket, put};
use super::moves::{all_records, crash, is_delete, make, make_unrecorded, remote};
use super::proxy::Proxy;
use super::share::{Rig, reads, wait_until, writable_builder};
use super::uploads::{is_put_of, left, stored, sync};
use super::writes::records;
use crate::s3::cachedir::RecordOp;
use crate::s3::record::{BatchRecord, EntryRecord, Record, RecordId};
use crate::tests::util::scratch_dir;
use crate::{
    FileTimes, Handle, OpenIntent, OpenOptions, S3Error, ShareBackend, SmbError, SmbPath,
    VolumeInfo,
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
    let file = renamed_file(&rig).await;
    file.write(0, &[1; 4096]).await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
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

#[tokio::test]
async fn replay_of_a_batch_delete_keeps_later_key_ownership() {
    let mut rig = Rig::writable_with(|b| b.upload_delay(Duration::ZERO)).await;
    if super::dirs::folds(&rig).await {
        return;
    }
    put(rig.store(), "d/", b"").await;
    put(rig.store(), "live", b"old").await;
    put(rig.store(), "other", b"old").await;
    let file = edit(&rig, "live", OpenIntent::Open).await;
    file.write(0, b"new").await.unwrap();
    file.close().await.unwrap();
    for (from, to) in [("live", "other"), ("other", "d/file")] {
        rig.backend
            .rename(&path(from), &path(to), true)
            .await
            .unwrap();
    }
    let (reached, resume) = rig.backend.pause_after_batch();
    rig.backend
        .rename(&path("d"), &path("e"), false)
        .await
        .unwrap();
    reached.notified().await;
    let member = all_records(&rig)
        .into_iter()
        .find_map(|record| match record {
            Record::Batch(batch) => batch.members.into_iter().find(|m| m.key == "e/file"),
            _ => None,
        })
        .unwrap();
    assert_eq!(member.gone, ["live", "other"]);
    assert!(member.apart.is_empty());
    make(&mut rig, "live", b"replacement").await;
    make(&mut rig, "OTHER", b"distinct").await;
    rig.backend.hold_uploads(false);
    wait_until("both new owners settle while the batch waits", || {
        matches!(records(&rig).as_slice(), [own] if own.id == member.id && own.apart == ["other"])
    })
    .await;
    let own = records(&rig).pop().unwrap();
    assert_eq!(own.generation, member.generation);
    assert_eq!(own.gone, ["other"]);
    rig.backend.hold_uploads(true);
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.record_writes.store(usize::MAX, SeqCst);
    rig.backend.unlink(&path("e/file")).await.unwrap();
    assert_eq!(left(&rig, "tmp"), 1);
    let (bucket, proxy, cache) = crash(rig, resume).await;
    let rig = Rig::start(bucket, proxy, cache, |b| b).await;
    let tomb = all_records(&rig)
        .into_iter()
        .find_map(|record| match record {
            Record::Tombstone(tomb) if tomb.id == member.id => Some(tomb),
            _ => None,
        })
        .unwrap();
    assert_eq!(tomb.keys, ["other"]);
    assert_eq!(tomb.apart, ["other"]);
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "live").await.unwrap(), b"replacement");
    assert_eq!(remote(&rig, "OTHER").await.unwrap(), b"distinct");
    assert_eq!(remote(&rig, "other").await, None);
}

async fn unlink_local_with_pending_delete(recorded: bool) {
    let (mut rig, mounted) = start().await;
    put(rig.store(), "base", b"old").await;
    let file = edit(&rig, "base", OpenIntent::Open).await;
    file.write(0, b"new").await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
    if recorded {
        make(&mut rig, "local", &[1; 8192]).await;
    } else {
        make_unrecorded(&mut rig, "local", &[1; 8192]).await;
    }
    let hooks = rig.backend.hooks();
    *hooks.volume.lock().unwrap() = (!mounted).then(|| volume(0));
    hooks.disk_full.store(true, SeqCst);
    hooks.record_writes.store(usize::MAX, SeqCst);
    rig.backend.unlink(&path("base")).await.unwrap();
    assert_eq!(left(&rig, "tmp"), 1);
    assert_eq!(left(&rig, "records"), usize::from(recorded));
    assert_eq!(left(&rig, "data"), 1);
    let _padding = mounted.then(|| fill_volume(rig.cache_dir()));
    rig.backend.unlink(&path("local")).await.unwrap();
    assert_eq!(left(&rig, "data"), 0);
    assert_eq!(left(&rig, "records"), 0);
    assert_eq!(rig.backend.reserved_bytes(), 0);
    if mounted {
        let info = rig.backend.volume_info().await.unwrap();
        assert!(info.caller_available_allocation_units > 0);
    } else {
        *hooks.volume.lock().unwrap() = Some(volume(8192));
    }
    hooks.record_writes.store(0, SeqCst);
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(left(&rig, "tmp"), 0);
    assert!(rig.backend.failures().is_empty());
    assert_eq!(remote(&rig, "base").await, None);
    assert_eq!(remote(&rig, "local").await, None);
}

#[tokio::test]
async fn a_recorded_local_file_can_free_space_for_a_pending_delete() {
    unlink_local_with_pending_delete(true).await;
}

#[tokio::test]
async fn an_unrecorded_local_file_can_free_space_for_a_pending_delete() {
    unlink_local_with_pending_delete(false).await;
}

#[tokio::test]
async fn settling_a_recovered_directory_keeps_the_file_tombstone() {
    let rig = Rig::writable().await;
    put(rig.store(), "d", b"file").await;
    let file = edit(&rig, "d", OpenIntent::Open).await;
    file.write(0, b"x").await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
    let mut dir = records(&rig).pop().unwrap();
    let (bucket, proxy, cache) = rig.stop().await;
    let root = cache.path();
    fs::rename(
        root.join("records").join(dir.id.as_str()),
        root.join("tmp").join(format!("{}.deleted", dir.id)),
    )
    .unwrap();
    dir.id = crate::s3::cachedir::new_id().unwrap();
    dir.is_dir = true;
    dir.local = None;
    dir.meta_pending = false;
    dir.base = None;
    fs::write(root.join("records").join(dir.id.as_str()), dir.encode()).unwrap();
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.fail_record_writes = true;
        b
    })
    .await;
    assert_eq!(records(&rig), [dir]);
    rig.backend.hold_sweeps(true);
    rig.backend.hooks().record_writes.store(0, SeqCst);
    rig.backend.hold_uploads(false);
    wait_until("the directory record settles", || records(&rig).is_empty()).await;
    assert!(matches!(all_records(&rig).as_slice(), [Record::Tombstone(t)] if t.keys == ["d"]));
    rig.backend.hold_sweeps(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "d").await, None);
}

#[tokio::test]
async fn a_full_volume_defers_retiring_a_replaced_file_without_data() {
    let (rig, mounted) = start().await;
    put(rig.store(), "old", b"target").await;
    put(rig.store(), "src", b"replacement").await;
    rig.backend
        .rename(&path("old"), &path("dst"), false)
        .await
        .unwrap();
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.record_write_skips.store(1, SeqCst);
    hooks.record_writes.store(usize::MAX, SeqCst);
    rig.backend
        .rename(&path("src"), &path("dst"), true)
        .await
        .unwrap();
    let before = records(&rig);
    assert_eq!(before.len(), 2);
    let target = before.iter().find_map(|r| r.replaces.as_ref()).unwrap();
    assert_eq!(target.keys, ["old"]);
    assert!(
        !rig.cache_dir()
            .join("data")
            .join(target.id.as_str())
            .exists()
    );
    let (bucket, proxy, cache) = rig.stop().await;
    let padding = mounted.then(|| fill_volume(cache.path()));
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.cache_volume = (!mounted).then(|| volume(0));
        b.fail_record_writes = !mounted;
        b
    })
    .await;
    assert_eq!(rig.backend.failures().len(), 1);
    assert_eq!(rig.backend.failures()[0].0, "old");
    if let Some(file) = padding {
        file.set_len(0).unwrap();
    } else {
        let hooks = rig.backend.hooks();
        *hooks.volume.lock().unwrap() = Some(volume(2 << 20));
        hooks.record_writes.store(0, SeqCst);
    }
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "dst").await.unwrap(), b"replacement");
    assert_eq!(remote(&rig, "old").await, None);
    assert_eq!(left(&rig, "records"), 0);
    assert_eq!(left(&rig, "conflicts"), 0);
    assert!(rig.backend.failures().is_empty());
}

#[tokio::test]
async fn restart_finishes_unlink_on_either_side_of_data_removal() {
    for removed in [false, true] {
        let rig = Rig::writable().await;
        put(rig.store(), "doc", b"original").await;
        let file = edit(&rig, "doc", OpenIntent::Open).await;
        file.write(0, b"new").await.unwrap();
        file.flush().await.unwrap();
        file.close().await.unwrap();
        let id = records(&rig).pop().unwrap().id;
        let (bucket, proxy, cache) = rig.stop().await;
        let root = cache.path();
        fs::rename(
            root.join("records").join(id.as_str()),
            root.join("tmp").join(format!("{id}.deleted")),
        )
        .unwrap();
        if removed {
            fs::remove_file(root.join("data").join(id.as_str())).unwrap();
        }
        let rig = Rig::start(bucket, proxy, cache, |b| b).await;
        assert_eq!(left(&rig, "data"), 0);
        assert!(
            matches!(super::moves::all_records(&rig).as_slice(), [Record::Tombstone(t)] if t.keys == ["doc"])
        );
        let rig = rig.restart_with(|b| b.held_uploads(false)).await;
        sync(&rig.backend).await.unwrap();
        assert_eq!(super::moves::remote(&rig, "doc").await, None);
        assert_eq!(left(&rig, "tmp"), 0);
    }
}

#[tokio::test]
async fn a_delete_marker_without_identity_cannot_change_buckets() {
    let rig = blocked().await;
    let id = records(&rig).pop().unwrap().id;
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.record_writes.store(usize::MAX, SeqCst);
    rig.backend.unlink(&path("base")).await.unwrap();
    assert_eq!(left(&rig, "records"), 0);
    assert_eq!(left(&rig, "data"), 0);
    let (_, proxy, cache) = rig.stop().await;
    let marker = cache.path().join("tmp").join(format!("{id}.deleted"));
    let bytes = fs::read(&marker).unwrap();
    let identity = cache.path().join("identity");
    fs::remove_file(&identity).unwrap();

    let other = TestBucket::new().await;
    put(&other.client, "base", b"other bucket").await;
    let built = writable_builder(&other, proxy.addr, cache.path())
        .held_uploads(false)
        .build()
        .await;
    if let Ok(backend) = &built {
        sync(backend).await.unwrap();
    }
    assert_eq!(proxy.count(is_delete), 0);
    assert!(matches!(built, Err(S3Error::InvalidArgument(why)) if why.contains("no identity")));
    assert!(!identity.exists());
    assert_eq!(fs::read(marker).unwrap(), bytes);
}

async fn recover_damaged_marker(damage: impl FnOnce(EntryRecord) -> Vec<u8>) {
    let mut rig = Rig::writable().await;
    put(rig.store(), "doc", b"old").await;
    let file = edit(&rig, "doc", OpenIntent::Open).await;
    file.write(0, b"new").await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
    let mut doc = records(&rig).pop().unwrap();
    make(&mut rig, "keep", b"pending").await;
    let (bucket, proxy, cache) = rig.stop().await;
    let root = cache.path().to_owned();
    let marker = root.join("tmp").join(format!("{}.deleted", doc.id));
    let damaged = damage(doc.clone());
    fs::write(&marker, &damaged).unwrap();
    fs::remove_file(root.join("records").join(doc.id.as_str())).unwrap();
    doc.local = None;
    doc.gone.push("obsolete".into());
    let batch = BatchRecord {
        id: crate::s3::cachedir::new_id().unwrap(),
        members: vec![doc],
    };
    fs::write(root.join("records").join(batch.id.as_str()), batch.encode()).unwrap();

    let rig = Rig::start(bucket, proxy, cache, |b| b).await;
    assert!(!marker.exists());
    assert!(matches!(records(&rig).as_slice(), [entry] if entry.key == "keep"));
    let conflicts = root.join("conflicts");
    let saved = fs::read_dir(conflicts)
        .unwrap()
        .map(|item| item.unwrap().path())
        .find(|path| fs::read(path).unwrap() == damaged)
        .unwrap();
    assert_eq!(fs::read(saved.with_extension("data")).unwrap(), b"new");
    let rig = rig.restart_with(|b| b.held_uploads(false)).await;
    sync(&rig.backend).await.unwrap();
    assert_eq!(rig.proxy.count(is_delete), 0);
    assert_eq!(remote(&rig, "doc").await.unwrap(), b"old");
    assert_eq!(remote(&rig, "keep").await.unwrap(), b"pending");
    assert_eq!(left(&rig, "conflicts"), 2);
    assert_eq!(left(&rig, "records"), 0);
}

#[tokio::test]
async fn a_truncated_delete_marker_moves_to_conflicts() {
    recover_damaged_marker(|doc| {
        let mut bytes = doc.encode().into_bytes();
        bytes.pop();
        bytes
    })
    .await;
}

#[tokio::test]
async fn a_malformed_delete_marker_moves_to_conflicts() {
    recover_damaged_marker(|_| b"invalid record\n".to_vec()).await;
}

#[tokio::test]
async fn a_delete_marker_with_another_id_moves_to_conflicts() {
    recover_damaged_marker(|mut doc| {
        doc.id = crate::s3::cachedir::new_id().unwrap();
        doc.encode().into_bytes()
    })
    .await;
}

#[tokio::test]
async fn a_delete_marker_with_the_wrong_key_moves_to_conflicts() {
    recover_damaged_marker(|mut doc| {
        doc.key = "other".into();
        doc.encode().into_bytes()
    })
    .await;
}

async fn replay_shared_delete(existing: bool) {
    let rig = Rig::writable().await;
    put(rig.store(), "old", b"old").await;
    let names: &[&str] = if existing {
        rig.backend.unlink(&path("old")).await.unwrap();
        &["doc"]
    } else {
        &["doc", "other"]
    };
    for &name in names {
        put(rig.store(), name, b"original").await;
        let file = edit(&rig, name, OpenIntent::Open).await;
        file.write(0, b"new").await.unwrap();
        file.flush().await.unwrap();
        file.close().await.unwrap();
    }
    let entries = records(&rig);
    let (bucket, proxy, cache) = rig.stop().await;
    for mut entry in entries {
        entry.gone.push("old".into());
        entry.apart.push("old".into());
        fs::write(
            cache.path().join("records").join(entry.id.as_str()),
            entry.encode(),
        )
        .unwrap();
    }
    let rig = Rig::start(bucket, proxy, cache, |b| b).await;
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.record_writes.store(usize::MAX, SeqCst);
    for &name in names {
        rig.backend.unlink(&path(name)).await.unwrap();
    }
    assert_eq!(left(&rig, "tmp"), names.len());
    let rig = rig.restart().await;
    assert_eq!(left(&rig, "conflicts"), 0);
    assert_eq!(left(&rig, "tmp"), 0);
    let mut keys = Vec::new();
    for record in super::moves::all_records(&rig) {
        let Record::Tombstone(tomb) = record else {
            panic!("expected a tombstone");
        };
        assert!(tomb.apart.iter().all(|key| tomb.keys.contains(key)));
        keys.extend(tomb.keys);
    }
    keys.sort();
    let mut expected = names.to_vec();
    expected.push("old");
    expected.sort();
    assert_eq!(keys, expected);
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    for name in expected {
        assert_eq!(super::moves::remote(&rig, name).await, None);
    }
    assert_eq!(left(&rig, "records"), 0);
}

#[tokio::test]
async fn replay_keeps_the_deleted_file_when_a_tombstone_owns_its_old_key() {
    replay_shared_delete(true).await;
}

#[tokio::test]
async fn replay_keeps_both_deleted_files_when_they_share_an_old_key() {
    replay_shared_delete(false).await;
}

async fn overlapping_batches(newest_first: bool) -> (Rig, RecordId, RecordId) {
    let rig = Rig::writable().await;
    for name in ["keep", "sub"] {
        let file = edit(&rig, name, OpenIntent::Create).await;
        file.write(0, name.as_bytes()).await.unwrap();
        file.flush().await.unwrap();
        file.close().await.unwrap();
    }
    let mut members = records(&rig);
    let (bucket, proxy, cache) = rig.stop().await;
    for member in &mut members {
        member.generation = 1;
        fs::write(
            cache.path().join("records").join(member.id.as_str()),
            member.encode(),
        )
        .unwrap();
        member.path = format!("b/{}", member.path);
        member.key.clone_from(&member.path);
        member.generation = 2;
    }
    let mut sub = members[1].clone();
    sub.path = "b/sub2".into();
    sub.key.clone_from(&sub.path);
    sub.generation = 3;
    let first = RecordId::from_bytes(&[1; 16]);
    let last = RecordId::from_bytes(&[2; 16]);
    let (older, newer) = if newest_first {
        (last, first)
    } else {
        (first, last)
    };
    for batch in [
        BatchRecord {
            id: older.clone(),
            members,
        },
        BatchRecord {
            id: newer.clone(),
            members: vec![sub],
        },
    ] {
        fs::write(
            cache.path().join("records").join(batch.id.as_str()),
            batch.encode(),
        )
        .unwrap();
    }
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.fail_record_writes = true;
        b
    })
    .await;
    let latest = rig.cache_dir().join("records").join(newer.as_str());
    wait_until("both batches attempted to save their members", || {
        rig.backend.hooks().record_writes.load(SeqCst) <= usize::MAX - 4 || !latest.exists()
    })
    .await;
    (rig, older, newer)
}

#[tokio::test]
async fn overlapping_batches_keep_the_newest_generation_until_it_is_durable() {
    for newest_first in [true, false] {
        let (rig, older, newer) = overlapping_batches(newest_first).await;
        let dir = rig.cache_dir().join("records");
        assert!(dir.join(older.as_str()).exists());
        assert!(dir.join(newer.as_str()).exists());
        let rig = rig.restart().await;
        let entries = records(&rig);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].key, "b/sub2");
        assert_eq!(entries[1].generation, 3);
        assert_eq!(left(&rig, "conflicts"), 0);
    }
}

#[tokio::test]
async fn overlapping_batches_cannot_restore_an_unlinked_new_file() {
    for newest_first in [false, true] {
        let (rig, older, _) = overlapping_batches(newest_first).await;
        rig.backend.unlink(&path("b/sub2")).await.unwrap();
        assert!(
            rig.cache_dir()
                .join("records")
                .join(older.as_str())
                .exists()
        );
        let rig = rig.restart().await;
        assert_eq!(left(&rig, "conflicts"), 0);
        assert_eq!(left(&rig, "tmp"), 0);
        let entries = records(&rig);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "b/keep");
    }
}

#[tokio::test]
async fn a_failed_variant_write_retries_without_another_put() {
    let rig = Rig::writable_with(|b| b.upload_delay(Duration::ZERO)).await;
    rig.backend.hold_sweeps(true);
    put(rig.store(), "DOC", b"old").await;
    // Keep another key in the tombstone. On a store that folds case,
    // settling DOC would otherwise remove the record instead of rewriting it.
    put(rig.store(), "other", b"other").await;
    rig.backend
        .rename(&path("DOC"), &path("other"), true)
        .await
        .unwrap();
    rig.backend.unlink(&path("other")).await.unwrap();
    let file = edit(&rig, "doc", OpenIntent::Create).await;
    file.write(0, b"new").await.unwrap();
    fail_record_after_store(&rig).await;
    let hooks = rig.backend.hooks();
    wait_until("a retry of the variant write", || {
        hooks.record_writes.load(SeqCst) <= usize::MAX - 2
    })
    .await;
    let puts = is_put_of(&rig.bucket.name, "doc");
    assert_eq!(rig.proxy.count(&puts), 1);
    assert!(matches!(file.write(0, b"x").await, Err(SmbError::DiskFull)));
    hooks.record_writes.store(0, SeqCst);
    rig.backend.hold_sweeps(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(rig.proxy.count(&puts), 1);
    assert_eq!(left(&rig, "records"), 0);
    assert_eq!(stored(&rig, "doc").await.0, b"new");
    file.close().await.unwrap();
}

#[tokio::test]
async fn sparse_fragments_only_credit_present_bytes() {
    let rig = Rig::writable().await;
    put(rig.store(), "base", &vec![1; 16 * 4096]).await;
    let file = edit(&rig, "base", OpenIntent::Open).await;
    for offset in 0..8 {
        file.write(offset * 8192, b"x").await.unwrap();
    }
    let other = edit(&rig, "other", OpenIntent::Create).await;
    *rig.backend.hooks().volume.lock().unwrap() = Some(volume(16 * 4096));
    assert!(matches!(
        other.truncate(4096).await,
        Err(SmbError::DiskFull)
    ));
    *rig.backend.hooks().volume.lock().unwrap() = Some(volume(17 * 4096));
    other.truncate(4096).await.unwrap();
    assert!(rig.backend.reserved_bytes() >= 17 * 4096 - 8);
}

#[tokio::test]
async fn oversized_local_record_stays_available_to_truncate() {
    let rig = Rig::writable().await;
    let file = edit(&rig, "doc", OpenIntent::Create).await;
    file.write(0, b"abc").await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
    let mut record = records(&rig).pop().unwrap();
    let (bucket, proxy, cache) = rig.stop().await;
    record.local.as_mut().unwrap().len = (50_000u64 << 30) + 1;
    fs::write(
        cache.path().join("records").join(record.id.as_str()),
        record.encode(),
    )
    .unwrap();
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.cache_volume = Some(volume(60_000u64 << 30));
        b
    })
    .await;
    assert_eq!(rig.backend.failures().len(), 1);
    assert!(sync(&rig.backend).await.is_err());
    assert_eq!(reads(&rig.proxy), 0);
    let file = edit(&rig, "doc", OpenIntent::Open).await;
    file.truncate(3).await.unwrap();
    file.close().await.unwrap();
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(stored(&rig, "doc").await.0, b"abc");
}

#[tokio::test]
async fn full_volume_with_a_directory_batch_allows_unlink() {
    let (rig, mounted) = start().await;
    put(rig.store(), "d/big", &vec![1; 5 * MIB]).await;
    let file = edit(&rig, "d\\big", OpenIntent::Open).await;
    file.write(0, &vec![2; 2 * MIB]).await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
    let (reached, resume) = rig.backend.pause_after_batch();
    rig.backend
        .rename(&path("d"), &path("e"), false)
        .await
        .unwrap();
    reached.notified().await;
    let (bucket, proxy, cache) = super::moves::crash(rig, resume).await;
    fs::remove_file(cache.path().join("reserve")).unwrap();
    let padding = mounted.then(|| fill_volume(cache.path()));
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.cache_volume = (!mounted).then(|| volume(0));
        b
    })
    .await;
    assert_eq!(rig.backend.failures().len(), 1);
    rig.backend.unlink(&path("e\\big")).await.unwrap();
    assert_eq!(left(&rig, "data"), 0);
    if let Some(file) = padding {
        file.set_len(0).unwrap();
    }
    let rig = rig.restart_with(|b| b.held_uploads(false)).await;
    sync(&rig.backend).await.unwrap();
    assert_eq!(left(&rig, "records"), 0);
    assert_eq!(left(&rig, "conflicts"), 0);
    assert_eq!(super::moves::remote(&rig, "d/big").await, None);
    assert_eq!(super::moves::remote(&rig, "e/big").await, None);
}

#[tokio::test]
async fn an_exhausted_inode_pool_allows_reclaim_with_a_partial_reserve() {
    let (rig, mounted) = start().await;
    put(rig.store(), "doc", &vec![1; 2 * MIB]).await;
    let file = edit(&rig, "doc", OpenIntent::Open).await;
    file.write(0, &vec![2; MIB]).await.unwrap();
    file.flush().await.unwrap();
    file.close().await.unwrap();
    let (bucket, proxy, cache) = rig.stop().await;
    fs::remove_file(cache.path().join("reserve")).unwrap();
    if mounted {
        let padding = fill_volume(cache.path());
        padding
            .set_len(padding.metadata().unwrap().len() - 8192)
            .unwrap();
    }
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.cache_volume = (!mounted).then(|| volume(8192));
        b.upload_delay(Duration::ZERO)
    })
    .await;
    let reserve = fs::metadata(rig.cache_dir().join("reserve")).unwrap().len();
    assert!((1..1 << 20).contains(&reserve));
    let record = records(&rig).pop().unwrap();
    let held = fs::File::open(rig.cache_dir().join("data").join(record.id.as_str())).unwrap();
    let mut exhausted = false;
    for i in 0..if mounted { 1024 } else { 0 } {
        if let Err(error) = fs::File::create(rig.cache_dir().join(format!("inode{i}"))) {
            assert_eq!(error.kind(), ErrorKind::StorageFull);
            exhausted = true;
            break;
        }
    }
    if !exhausted {
        let hooks = rig.backend.hooks();
        hooks.disk_full.store(true, SeqCst);
        hooks.record_writes.store(2, SeqCst);
    }
    rig.backend.unlink(&path("doc")).await.unwrap();
    assert_eq!(left(&rig, "data"), 0);
    assert_eq!(left(&rig, "tmp"), 1);
    assert_eq!(rig.backend.failures().len(), 1);
    let rig = rig.restart().await;
    if exhausted {
        assert_eq!(left(&rig, "tmp"), 1);
        assert_eq!(rig.backend.failures().len(), 1);
    }
    drop(held);
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(super::moves::remote(&rig, "doc").await, None);
    assert_eq!(left(&rig, "tmp"), 0);
    assert!(rig.backend.failures().is_empty());
}

#[tokio::test]
async fn a_pending_delete_cannot_replay_a_key_after_its_new_owner_settles() {
    let rig = Rig::writable().await;
    for name in ["live", "removed"] {
        put(rig.store(), name, b"old").await;
        let file = edit(&rig, name, OpenIntent::Open).await;
        file.write(0, b"new").await.unwrap();
        file.flush().await.unwrap();
        file.close().await.unwrap();
    }
    let mut removed = records(&rig).pop().unwrap();
    let (bucket, proxy, cache) = rig.stop().await;
    removed.gone.push("live".into());
    fs::write(
        cache.path().join("records").join(removed.id.as_str()),
        removed.encode(),
    )
    .unwrap();
    let rig = Rig::start(bucket, proxy, cache, |b| b.upload_delay(Duration::ZERO)).await;
    rig.backend.hold_sweeps(true);
    let hooks = rig.backend.hooks();
    hooks.disk_full.store(true, SeqCst);
    hooks.record_writes.store(usize::MAX, SeqCst);
    rig.backend.unlink(&path("removed")).await.unwrap();
    assert_eq!(left(&rig, "tmp"), 1);
    rig.backend.hold_uploads(false);
    wait_until("the live upload lands", || {
        rig.proxy.count(is_put_of(&rig.bucket.name, "live")) == 1
    })
    .await;
    hooks.record_writes.store(0, SeqCst);
    wait_until("the live record settles", || records(&rig).is_empty()).await;
    let rig = rig.restart_with(|b| b.held_uploads(false)).await;
    sync(&rig.backend).await.unwrap();
    assert_eq!(super::moves::remote(&rig, "live").await.unwrap(), b"new");
    assert_eq!(super::moves::remote(&rig, "removed").await, None);
}

#[tokio::test]
async fn sync_clears_an_empty_delete_after_batch_rewrite_runs_out_of_space() {
    for restart in [false, true] {
        let (rig, _, _) = overlapping_batches(false).await;
        rig.backend.unlink(&path("b/sub2")).await.unwrap();
        assert_eq!(left(&rig, "tmp"), 1);
        let rig = if restart {
            rig.restart_with(|mut b| {
                b.fail_record_writes = true;
                b
            })
            .await
        } else {
            rig
        };
        rig.backend.hooks().record_writes.store(0, SeqCst);
        rig.backend.hold_uploads(false);
        sync(&rig.backend).await.unwrap();
        assert_eq!(left(&rig, "tmp"), 0);
        assert_eq!(left(&rig, "records"), 0);
        let rig = rig.restart_with(|b| b.held_uploads(false)).await;
        sync(&rig.backend).await.unwrap();
        assert_eq!(rig.proxy.count(super::moves::is_delete), 0);
        assert_eq!(super::moves::remote(&rig, "b/keep").await.unwrap(), b"keep");
    }
}

#[tokio::test]
async fn a_settled_subtree_move_cannot_reappear_in_the_parent_batch() {
    let rig = Rig::writable_with(|b| b.upload_delay(Duration::ZERO)).await;
    put(rig.store(), "a/sub/f", b"bytes").await;
    let (reached, resume) = rig.backend.pause_after_batch();
    rig.backend
        .rename(&path("a"), &path("b"), false)
        .await
        .unwrap();
    reached.notified().await;
    rig.backend
        .rename(&path("b/sub"), &path("c"), false)
        .await
        .unwrap();
    rig.backend.hold_uploads(false);
    wait_until("the subtree settles while the parent batch waits", || {
        matches!(
            super::moves::all_records(&rig).as_slice(),
            [Record::Batch(_)]
        ) && rig.proxy.count(is_put_of(&rig.bucket.name, "c/f")) > 0
    })
    .await;
    let (bucket, proxy, cache) = super::moves::crash(rig, resume).await;
    let rig = Rig::start(bucket, proxy, cache, |b| b).await;
    assert!(records(&rig).iter().all(|entry| entry.key != "b/sub/f"));
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(super::moves::remote(&rig, "b/sub/f").await, None);
    assert_eq!(super::moves::remote(&rig, "c/f").await.unwrap(), b"bytes");
}

#[tokio::test]
async fn replacing_a_local_target_removes_it_from_older_batches() {
    let (rig, older, _) = overlapping_batches(false).await;
    put(rig.store(), "source", b"replacement").await;
    rig.backend.hooks().record_writes.store(0, SeqCst);
    rig.backend
        .rename(&path("source"), &path("b/sub2"), true)
        .await
        .unwrap();
    assert!(
        rig.cache_dir()
            .join("records")
            .join(older.as_str())
            .exists()
    );
    let rig = rig.restart().await;
    assert_eq!(left(&rig, "conflicts"), 0);
    assert!(records(&rig).iter().all(|entry| entry.key != "b/sub"));
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(super::moves::remote(&rig, "b/sub").await, None);
    assert_eq!(
        super::moves::remote(&rig, "b/sub2").await.unwrap(),
        b"replacement"
    );
}

#[tokio::test]
async fn a_recovered_move_back_flushes_the_older_batch_before_finishing() {
    let rig = Rig::writable().await;
    for name in ["a", "b", "f"] {
        put(rig.store(), name, name.as_bytes()).await;
        rig.backend
            .rename(&path(name), &path(&format!("away-{name}")), false)
            .await
            .unwrap();
    }
    let mut members = records(&rig);
    let (bucket, proxy, cache) = rig.stop().await;
    let dir = cache.path().join("records");
    for member in &mut members {
        member.generation += 1;
    }
    let mut back = members[2].clone();
    back.path = "f".into();
    back.key.clone_from(&back.path);
    back.gone.clear();
    back.generation += 1;
    assert!(!back.has_work());
    let older = BatchRecord {
        id: RecordId::from_bytes(&[1; 16]),
        members,
    };
    let newer = BatchRecord {
        id: RecordId::from_bytes(&[2; 16]),
        members: vec![back],
    };
    for batch in [&older, &newer] {
        fs::write(dir.join(batch.id.as_str()), batch.encode()).unwrap();
    }
    let rig = Rig::start(bucket, proxy, cache, |mut b| {
        b.fail_record_writes = true;
        b
    })
    .await;
    let latest = dir.join(newer.id.as_str());
    wait_until("both batches run out of space", || {
        rig.backend.hooks().record_writes.load(SeqCst) <= usize::MAX - 5 || !latest.exists()
    })
    .await;
    assert!(latest.exists());
    let hold = rig.backend.hold_io("away-a").unwrap();
    rig.backend.hooks().record_writes.store(0, SeqCst);
    wait_until("the move back finishes", || !latest.exists()).await;
    let disk = fs::read(dir.join(older.id.as_str())).unwrap();
    let Record::Batch(batch) = Record::decode(&disk).unwrap() else {
        panic!("expected the older batch");
    };
    assert!(batch.members.iter().all(|entry| entry.key != "away-f"));
    let (bucket, proxy, cache) = rig.stop_after(|| drop(hold)).await;
    let rig = Rig::start(bucket, proxy, cache, |b| b.held_uploads(false)).await;
    sync(&rig.backend).await.unwrap();
    assert_eq!(super::moves::remote(&rig, "away-f").await, None);
    assert_eq!(super::moves::remote(&rig, "f").await.unwrap(), b"f");
}
