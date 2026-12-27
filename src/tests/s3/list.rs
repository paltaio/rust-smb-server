//! Concurrent directory reads through one backend.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Barrier, Notify};
use tokio::task::JoinSet;

use super::fixture::put;
use super::moves::make;
use super::proxy::Fault;
use super::share::{Rig, filetime, heads, listings, open_handle, put_with, wait_until};
use super::uploads::{held, sync};

#[tokio::test]
async fn concurrent_cold_browse_coalesces_requests() {
    const FILES: usize = 64;
    const PEERS: usize = 8;
    let rig = Rig::with(|builder| {
        builder
            .metadata_ttl(Duration::from_secs(60))
            .listing_metadata_max(FILES)
            .upload_concurrency(1)
    })
    .await;
    for i in 0..FILES {
        put_with(
            rig.store(),
            &format!("file-{i:02}"),
            &vec![0; i + 1],
            &[
                ("mtime", &format!("{}", 1_700_000_000 + i)),
                ("smb-attributes", "22"),
            ],
        )
        .await;
    }
    let start = Arc::new(Barrier::new(PEERS));
    let mut peers = JoinSet::new();
    for _ in 0..PEERS {
        let root = open_handle(&rig.backend, "").await;
        let start = Arc::clone(&start);
        peers.spawn(async move {
            start.wait().await;
            root.list_dir(None).await.unwrap()
        });
    }
    while let Some(peer) = peers.join_next().await {
        let rows = peer.unwrap();
        assert_eq!(rows.len(), FILES);
        for (i, row) in rows.iter().enumerate() {
            let info = &row.info;
            assert_eq!(info.name, format!("file-{i:02}"));
            assert_eq!(info.end_of_file, i as u64 + 1);
            assert_eq!(info.last_write_time, filetime(1_700_000_000 + i as u64, 0));
            assert_eq!(info.file_attributes, 0x22);
        }
    }
    let (lists, heads) = (listings(&rig.proxy), heads(&rig.proxy));
    eprintln!("{PEERS} peers, {FILES} files, {lists} LIST, {heads} HEAD");
    assert!(lists <= 2 && heads <= FILES, "{lists} LIST, {heads} HEAD");
}

#[tokio::test]
async fn cancelling_one_browse_keeps_the_other_waiting_for_the_same_reply() {
    for head in [false, true] {
        held_browse(head, false).await;
    }
}

#[tokio::test]
async fn a_later_browse_keeps_its_deadline_after_the_first_times_out() {
    for head in [false, true] {
        held_browse(head, true).await;
    }
}

async fn advance_clock() {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(20)).await;
    tokio::time::resume();
}

async fn held_browse(head: bool, expire: bool) {
    let rig = Rig::with(|b| b.request_timeout(Duration::from_secs(30))).await;
    put_with(rig.store(), "file", b"x", &[("mtime", "1700000000")]).await;
    let ready = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    rig.proxy.inject(
        move |seen| {
            if head {
                seen.method == "HEAD"
            } else {
                seen.has_param("delimiter")
            }
        },
        Fault::HoldAnswer {
            ready: Arc::clone(&ready),
            release: Arc::clone(&release),
        },
        1,
    );
    let browse = || {
        let backend = rig.backend.clone();
        tokio::spawn(async move {
            let root = open_handle(&backend, "").await;
            root.list_dir(None).await
        })
    };
    let first = browse();
    tokio::time::timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    if expire {
        advance_clock().await;
    }
    let second = browse();
    let waiters = || {
        let (lists, heads) = rig.backend.metadata_waiters();
        if head { heads } else { lists }
    };
    wait_until("both readers", || waiters() == 2).await;
    if expire {
        advance_clock().await;
        let result = first.await.unwrap();
        if head {
            assert_ne!(
                result.unwrap()[0].info.last_write_time,
                filetime(1_700_000_000, 0)
            );
        } else {
            assert!(result.is_err());
        }
    } else {
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
    }
    wait_until("one reader", || waiters() == 1).await;
    release.notify_one();
    let rows = second.await.unwrap().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].info.name, "file");
    assert_eq!(rows[0].info.last_write_time, filetime(1_700_000_000, 0));
    assert_eq!((listings(&rig.proxy), heads(&rig.proxy)), (1, 1));
    assert_eq!(rig.backend.metadata_requests(), 0);
    assert_eq!(rig.backend.listing_reads(), 0);
    assert_eq!(rig.backend.lookup_keys(), 0);
}

#[tokio::test]
async fn a_browse_after_sync_skips_an_older_listing_still_in_flight() {
    let mut rig = Rig::writable_with(held).await;
    make(&mut rig, "uploaded", b"data").await;
    rig.backend.limit_listing_rows(100_000);
    let ready = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    rig.proxy.inject(
        |seen| seen.has_param("delimiter"),
        Fault::HoldAnswer {
            ready: Arc::clone(&ready),
            release: Arc::clone(&release),
        },
        1,
    );
    let first = open_handle(&rig.backend, "").await;
    let older = tokio::spawn(async move { first.list_dir(None).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    put(rig.store(), "external", "other").await;
    let root = open_handle(&rig.backend, "").await;
    let newer = tokio::time::timeout(Duration::from_secs(5), root.list_dir(None))
        .await
        .unwrap()
        .unwrap();
    let count = listings(&rig.proxy);
    release.notify_one();
    for rows in [
        newer,
        older.await.unwrap(),
        root.list_dir(None).await.unwrap(),
    ] {
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].info.name, "external");
        assert_eq!(rows[1].info.name, "uploaded");
    }
    assert_eq!(listings(&rig.proxy), count);
    assert_eq!(rig.backend.metadata_requests(), 0);
}
