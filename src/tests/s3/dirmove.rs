use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use super::dirs::{folds, keys};
use super::fixture::{foreground, put};
use super::moves::{deletes_key, is_delete, make, path, remote};
use super::proxy::{Fault, Reply};
use super::share::{Rig, listing_reply, open_handle, put_all, wait_for_requests, wait_until};
use super::uploads::{held, is_put_of, stored, sync, uploading};
use crate::{ShareBackend, SmbError};

#[tokio::test]
async fn folder_move_avoids_per_file_lists() {
    for source in ["src", "parent/src"] {
        let rig = Rig::writable_with(uploading).await;
        let names: Vec<_> = (0..128).map(|i| format!("{i:03}.txt")).collect();
        put_all(
            rig.store(),
            names
                .iter()
                .map(|name| format!("{source}/{name}"))
                .collect(),
        )
        .await;
        put(rig.store(), "parent/only.txt", b"only").await;
        let lists = || rig.proxy.count(|seen| seen.has_param("list-type"));
        let before = lists();
        rig.backend
            .rename(&path(source), &path("dst"), false)
            .await
            .unwrap();
        sync(&rig.backend).await.unwrap();
        let count = lists() - before;
        eprintln!("{source} -> dst used {count} LIST requests");
        assert!(count <= 10, "{source} -> dst used {count} LIST requests");
        let mut expected = vec!["dst/".to_owned()];
        expected.extend(names.iter().map(|name| format!("dst/{name}")));
        expected.push("parent/only.txt".to_owned());
        assert_eq!(keys(&rig).await, expected);
        for name in names {
            let (data, _) = stored(&rig, &format!("dst/{name}")).await;
            assert_eq!(data, format!("{source}/{name}").as_bytes());
        }

        rig.backend.unlink(&path("parent/only.txt")).await.unwrap();
        sync(&rig.backend).await.unwrap();
        assert_eq!(remote(&rig, "parent/only.txt").await, None);
        assert_eq!(remote(&rig, "parent/").await.unwrap(), b"");
    }
}

async fn hold_last_copy(rig: &Rig) -> Arc<Notify> {
    for key in ["p/src/a", "p/src/b"] {
        put(rig.store(), key, b"x").await;
    }
    let release = Arc::new(Notify::new());
    let last = || is_put_of(&rig.bucket.name, "dst/b");
    rig.proxy
        .inject(last(), Fault::Hold(Arc::clone(&release)), 1);
    rig.backend
        .rename(&path("p/src"), &path("dst"), false)
        .await
        .unwrap();
    wait_for_requests(&rig.proxy, 1, last()).await;
    wait_for_requests(&rig.proxy, 1, deletes_key("p/src/a")).await;
    release
}

async fn advance_clock(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

#[tokio::test]
async fn folder_move_rechecks_an_expired_sibling_before_the_last_delete() {
    let ttl = Duration::from_secs(5);
    let rig = Rig::writable_with(|b| uploading(b).metadata_ttl(ttl).upload_concurrency(2)).await;
    put(rig.store(), "p/keep", b"x").await;
    let release = hold_last_copy(&rig).await;
    assert_eq!(remote(&rig, "p/").await, None);
    rig.store()
        .delete_object("p/keep", foreground())
        .await
        .unwrap();
    advance_clock(ttl + Duration::from_secs(1)).await;
    release.notify_one();
    sync(&rig.backend).await.unwrap();
    assert_eq!(keys(&rig).await, ["dst/", "dst/a", "dst/b", "p/"]);
}

#[tokio::test]
async fn folder_move_recreates_an_expired_parent_marker_before_the_last_delete() {
    let ttl = Duration::from_secs(5);
    for cached in [false, true] {
        let rig =
            Rig::writable_with(|b| uploading(b).metadata_ttl(ttl).upload_concurrency(2)).await;
        put(rig.store(), "p/", b"").await;
        if cached {
            open_handle(&rig.backend, "p").await.close().await.unwrap();
            advance_clock(Duration::from_secs(3)).await;
        }
        let release = hold_last_copy(&rig).await;
        let marker = is_put_of(&rig.bucket.name, "p/");
        assert_eq!(rig.proxy.count(&marker), 0);

        // The gateway cannot remove a nonempty directory independently of its children.
        rig.proxy.inject(
            |seen| {
                seen.has_param("list-type") && seen.query().split('&').any(|p| p == "prefix=p%2F")
            },
            Fault::Reply(listing_reply(&[("p/src/b", 1)], &[])),
            1,
        );
        advance_clock(if cached { Duration::from_secs(3) } else { ttl }).await;
        release.notify_one();
        sync(&rig.backend).await.unwrap();
        let sent = rig.proxy.seen();
        let delete = sent.iter().position(deletes_key("p/src/b")).unwrap();
        assert!(sent[..delete].iter().any(marker), "cached: {cached}");
        assert_eq!(keys(&rig).await, ["dst/", "dst/a", "dst/b", "p/"]);
    }
}

#[tokio::test]
async fn a_sibling_deleted_during_the_listing_does_not_replace_the_parent_marker() {
    let rig = Rig::writable_with(uploading).await;
    put(rig.store(), "parent/a", b"a").await;
    put(rig.store(), "parent/b", b"b").await;
    let delete = Arc::new(Notify::new());
    rig.proxy
        .inject(is_delete, Fault::Hold(Arc::clone(&delete)), 1);
    rig.backend
        .rename(&path("parent/a"), &path("a"), false)
        .await
        .unwrap();
    wait_for_requests(&rig.proxy, 1, is_delete).await;

    rig.backend.hold_uploads(true);
    rig.backend
        .rename(&path("parent/b"), &path("b"), false)
        .await
        .unwrap();
    let ready = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    rig.proxy.inject(
        |seen| seen.has_param("list-type"),
        Fault::HoldAnswer {
            ready: Arc::clone(&ready),
            release: Arc::clone(&release),
        },
        1,
    );
    rig.backend.hold_uploads(false);
    tokio::time::timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    delete.notify_one();
    wait_until("the first move finishes", || rig.backend.overlay_len() == 1).await;
    release.notify_one();
    sync(&rig.backend).await.unwrap();
    assert_eq!(keys(&rig).await, ["a", "b", "parent/"]);
}

#[tokio::test]
async fn a_failed_marker_put_leaves_the_next_sibling_to_retry_it() {
    let rig = Rig::writable_with(held).await;
    put(rig.store(), "parent/src/a", b"a").await;
    put(rig.store(), "parent/src/b", b"b").await;
    rig.backend
        .rename(&path("parent/src"), &path("dst"), false)
        .await
        .unwrap();
    let marker = || is_put_of(&rig.bucket.name, "parent/");
    rig.proxy
        .inject(marker(), Fault::Reply(Reply::error(403, "AccessDenied")), 1);
    rig.backend.hold_uploads(false);
    assert_eq!(
        sync(&rig.backend).await.unwrap_err().http_status(),
        Some(403)
    );
    wait_for_requests(&rig.proxy, 2, marker()).await;
    let rig = rig.restart_with(uploading).await;
    sync(&rig.backend).await.unwrap();
    assert_eq!(keys(&rig).await, ["dst/", "dst/a", "dst/b", "parent/"]);
}

#[tokio::test]
async fn rename_does_not_swallow_sibling_or_moved_child() {
    let rig = Rig::writable_with(held).await;
    let separate = !folds(&rig).await;
    put(rig.store(), "D/one", b"one").await;
    put(rig.store(), "D/item", b"item").await;
    put(rig.store(), "x/anchor", b"x").await;
    let sibling = if separate {
        put(rig.store(), "d/two", b"two").await;
        Some(open_handle(&rig.backend, "d/two").await)
    } else {
        None
    };
    let child = open_handle(&rig.backend, "D/item").await;
    let (listed, resume) = rig.backend.pause_after_listing();
    let moving = tokio::spawn({
        let backend = rig.backend.clone();
        async move { backend.rename(&path("D"), &path("E"), false).await }
    });
    tokio::time::timeout(Duration::from_secs(5), listed.notified())
        .await
        .unwrap();
    rig.backend
        .rename(&path("D/item"), &path("x/item"), false)
        .await
        .unwrap();
    resume.notify_one();
    moving.await.unwrap().unwrap();
    child.close().await.unwrap();
    if let Some(sibling) = sibling {
        sibling.close().await.unwrap();
    }
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "E/one").await.unwrap(), b"one");
    assert_eq!(remote(&rig, "D/one").await, None);
    if separate {
        assert_eq!(
            keys(&rig).await,
            ["E/", "E/one", "d/two", "x/anchor", "x/item"]
        );
        assert_eq!(remote(&rig, "d/two").await.unwrap(), b"two");
    }
    assert_eq!(remote(&rig, "x/item").await.unwrap(), b"item");
    assert_eq!(remote(&rig, "E/item").await, None);

    if !separate {
        return;
    }
    let mut rig = Rig::writable_with(held).await;
    put(rig.store(), "D/one", b"one").await;
    put(rig.store(), "d/two", b"two").await;
    make(&mut rig, "d\\pending", b"pending").await;
    assert!(matches!(
        rig.backend.rename(&path("D"), &path("E"), false).await,
        Err(SmbError::AccessDenied)
    ));
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(keys(&rig).await, ["D/one", "d/pending", "d/two"]);
    assert_eq!(remote(&rig, "d/pending").await.unwrap(), b"pending");
}
