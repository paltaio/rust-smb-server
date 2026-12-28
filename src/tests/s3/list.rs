//! Concurrent directory reads through one backend.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Barrier, Notify};
use tokio::task::JoinSet;

use super::fixture::put;
use super::moves::make;
use super::proxy::{Fault, Reply};
use super::share::{Rig, filetime, heads, listings, open_handle, put_with, wait_until};
use super::uploads::{held, sync};
use super::writes::create_options;
use crate::{S3Error, ShareBackend, SmbError};

#[tokio::test]
async fn a_name_claim_does_not_wait_for_a_browse_row_head() {
    for name in ["file", "FILE"] {
        let rig = Rig::writable_with(|b| held(b).metadata_ttl(Duration::from_secs(60))).await;
        put(rig.store(), "file", b"x").await;
        let root = open_handle(&rig.backend, "").await;
        let release = Arc::new(Notify::new());
        rig.proxy.inject(
            |seen| seen.method == "HEAD",
            Fault::Hold(Arc::clone(&release)),
            1,
        );
        let browse = tokio::spawn(async move { root.list_dir(None).await });
        wait_until("the browse requested the row", || heads(&rig.proxy) == 1).await;
        let claim = tokio::time::timeout(
            Duration::from_secs(5),
            rig.backend
                .open(&name.parse().unwrap(), create_options(false)),
        )
        .await;
        release.notify_one();
        assert_eq!(browse.await.unwrap().unwrap().len(), 1);
        assert!(matches!(
            claim.expect("claim waited for the browse"),
            Err(SmbError::Exists)
        ));
        assert_eq!(heads(&rig.proxy), 2);
    }
}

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
async fn a_repeated_continuation_token_ends_the_shared_listing() {
    let rig = Rig::new().await;
    put(rig.store(), "real", b"x").await;
    let release = Arc::new(Notify::new());
    let page = |token: &str| {
        Reply::new(
            200,
            format!(
                "<ListBucketResult><IsTruncated>true</IsTruncated>\
                 <CommonPrefixes><Prefix>partial/</Prefix></CommonPrefixes>\
                 <NextContinuationToken>{token}</NextContinuationToken></ListBucketResult>"
            ),
        )
    };
    let list = |seen: &super::proxy::Seen| seen.has_param("delimiter");
    rig.proxy
        .inject(list, Fault::HoldReply(Arc::clone(&release), page("a")), 1);
    rig.proxy.inject(list, Fault::Reply(page("b")), 1);
    rig.proxy.inject(list, Fault::Reply(page("a")), 1);
    let mut readers = JoinSet::new();
    for _ in 0..2 {
        let root = open_handle(&rig.backend, "").await;
        readers.spawn(async move { root.list_dir(None).await });
    }
    wait_until("both readers", || rig.backend.metadata_waiters().0 == 2).await;
    release.notify_one();
    let results = tokio::time::timeout(Duration::from_secs(5), readers.join_all())
        .await
        .unwrap();
    assert_eq!(listings(&rig.proxy), 3);
    for result in results {
        let Err(SmbError::Io(error)) = result else {
            panic!("expected a listing error");
        };
        assert!(matches!(
            error.downcast::<S3Error>(),
            Ok(S3Error::InvalidResponse(_))
        ));
    }
    assert_eq!(rig.backend.metadata_requests(), 0);
    assert_eq!(rig.backend.listing_reads(), 0);
    let root = open_handle(&rig.backend, "").await;
    let rows = root.list_dir(None).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].info.name, "real");
    assert_eq!(listings(&rig.proxy), 4);
}

#[tokio::test]
async fn overlapping_readers_cannot_extend_a_stalled_listing_indefinitely() {
    let rig = Rig::with(|b| b.request_timeout(Duration::from_secs(10))).await;
    put(rig.store(), "file", b"x").await;
    rig.proxy
        .inject(|seen| seen.has_param("delimiter"), Fault::Stall, 1);
    let mut readers = JoinSet::new();
    for i in 0..3 {
        let root = open_handle(&rig.backend, "").await;
        readers.spawn(async move { root.list_dir(None).await });
        wait_until("readers share the listing", || {
            rig.backend.metadata_waiters().0 == if i == 0 { 1 } else { 2 }
        })
        .await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::time::resume();
        if i > 0 {
            assert!(readers.join_next().await.unwrap().unwrap().is_err());
        }
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        assert!(readers.join_next().await.unwrap().unwrap().is_err());
    })
    .await
    .expect("the shared request expires before the last reader");
    assert_eq!(listings(&rig.proxy), 1);
    assert_eq!(rig.backend.metadata_requests(), 0);
    assert_eq!(rig.backend.listing_reads(), 0);
    let root = open_handle(&rig.backend, "").await;
    assert_eq!(root.list_dir(None).await.unwrap()[0].info.name, "file");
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
