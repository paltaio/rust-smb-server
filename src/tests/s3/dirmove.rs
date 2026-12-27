use std::time::Duration;

use super::dirs::{folds, keys};
use super::fixture::put;
use super::moves::{make, path, remote};
use super::share::{Rig, open_handle};
use super::uploads::{held, sync};
use crate::{ShareBackend, SmbError};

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
