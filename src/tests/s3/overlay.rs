use super::fixture::put;
use super::moves::{crash, folds_case, make, path, remote};
use super::share::{Rig, open_handle, wait_until_async};
use super::uploads::{held, sync};
use crate::{OpenOptions, ShareBackend};

#[tokio::test]
async fn apart_distinction_survives_tomb_transfer_and_restart() {
    async fn visible(rig: &Rig) -> bool {
        let root = open_handle(&rig.backend, "").await;
        let rows = root.list_dir(None).await.unwrap();
        assert!(!rows.iter().any(|row| row.info.name == "README"));
        rows.iter().any(|row| row.info.name == "readme")
    }

    let mut rig = Rig::writable_with(held).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "README", "old").await;
    rig.backend
        .rename(&path("README"), &path("moved"), false)
        .await
        .unwrap();
    let (reached, resume) = rig.backend.pause_after_landing();
    rig.backend.hold_uploads(false);
    reached.notified().await;
    make(&mut rig, "readme", b"keep").await;
    wait_until_async("the new spelling leaves the overlay", async || {
        rig.backend.overlay_len() == 1 && remote(&rig, "readme").await.as_deref() == Some(b"keep")
    })
    .await;
    assert!(visible(&rig).await);

    let (bucket, proxy, cache) = crash(rig, resume).await;
    let rig = Rig::start(bucket, proxy, cache, held).await;
    let recovered_entry = visible(&rig).await;
    rig.backend.unlink(&path("moved")).await.unwrap();
    let transferred = visible(&rig).await;
    let rig = rig.restart_with(held).await;
    let recovered_tomb = visible(&rig).await;
    assert_eq!(remote(&rig, "README").await.unwrap(), b"old");
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "README").await, None);
    assert_eq!(remote(&rig, "moved").await, None);
    assert_eq!(remote(&rig, "readme").await.unwrap(), b"keep");
    assert_eq!(
        [recovered_entry, transferred, recovered_tomb],
        [true; 3],
        "readme must stay visible after entry recovery, unlink and tombstone recovery"
    );
}

#[tokio::test]
async fn case_twin_handles_stay_bound_to_exact_keys() {
    let upper = ("README", "UPPER", "UPPER-NEW");
    let lower = ("readme", "lower", "lower-new");
    for ((keep, before, after), (remove, other, _)) in [(upper, lower), (lower, upper)] {
        let rig = Rig::writable_with(held).await;
        if folds_case(&rig).await {
            return;
        }
        put(rig.store(), keep, before).await;
        put(rig.store(), remove, other).await;
        let opts = OpenOptions {
            write: true,
            ..OpenOptions::default()
        };
        let (first, _) = rig.backend.open(&path(keep), opts).await.unwrap();
        let second = open_handle(&rig.backend, remove).await;
        assert_eq!(first.read(0, 32).await.unwrap(), before, "{keep}");
        assert_eq!(second.read(0, 32).await.unwrap(), other, "{remove}");

        first.write(0, after.as_bytes()).await.unwrap();
        assert_eq!(second.read(0, 32).await.unwrap(), other, "{remove}");
        rig.backend.unlink(&path(remove)).await.unwrap();
        assert_eq!(first.read(0, 32).await.unwrap(), after, "{keep}");
        first.close().await.unwrap();
        second.close().await.unwrap();
        rig.backend.hold_uploads(false);
        sync(&rig.backend).await.unwrap();
        assert_eq!(remote(&rig, keep).await.unwrap(), after.as_bytes());
        assert_eq!(remote(&rig, remove).await, None);
    }
}

#[tokio::test]
async fn a_pending_write_leaves_the_other_spelling_readable_until_it_can_be_edited() {
    let rig = Rig::writable_with(held).await;
    if folds_case(&rig).await {
        return;
    }
    for key in ["README", "readme"] {
        put(rig.store(), key, "same").await;
    }
    let opts = OpenOptions {
        write: true,
        ..OpenOptions::default()
    };
    let (upper, _) = rig.backend.open(&path("README"), opts).await.unwrap();
    upper.write(0, b"first").await.unwrap();
    let (lower, _) = rig.backend.open(&path("readme"), opts).await.unwrap();
    assert_eq!(lower.read(0, 32).await.unwrap(), "same");
    let folded = open_handle(&rig.backend, "ReadMe").await;
    assert_eq!(folded.read(0, 32).await.unwrap(), "first");
    assert!(matches!(
        lower.write(0, b"second").await,
        Err(crate::SmbError::Sharing)
    ));
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    lower.write(0, b"second").await.unwrap();
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "README").await.unwrap(), b"first");
    assert_eq!(remote(&rig, "readme").await.unwrap(), b"second");
}
