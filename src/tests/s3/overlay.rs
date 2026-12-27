use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use super::fixture::put;
use super::moves::{crash, folds_case, make, path, remote};
use super::proxy::Fault;
use super::share::{Rig, open_handle, wait_until, wait_until_async};
use super::uploads::{held, sync, uploading};
use super::writes::create_options;
use crate::{OpenAction, OpenIntent, OpenOptions, ShareBackend, SmbError};

fn hold_missing_head(rig: &Rig) -> (Arc<Notify>, Arc<Notify>) {
    let ready = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    rig.proxy.inject(
        |s| s.method == "HEAD" && s.target.ends_with("/race.txt"),
        Fault::HoldAnswer {
            ready: ready.clone(),
            release: release.clone(),
        },
        1,
    );
    (ready, release)
}

async fn upload_while_paused(
    rig: &Rig,
    winner: &str,
    (ready, release): (Arc<Notify>, Arc<Notify>),
) {
    tokio::time::timeout(Duration::from_secs(5), ready.notified())
        .await
        .unwrap();
    let before = rig.backend.overlay_len();
    let (file, _) = rig
        .backend
        .open(&path(winner), create_options(false))
        .await
        .unwrap();
    file.write(0, b"important data").await.unwrap();
    sync(&rig.backend).await.unwrap();
    file.close().await.unwrap();
    wait_until("the uploaded file leaves the overlay", || {
        rig.backend.overlay_len() == before
    })
    .await;
    release.notify_one();
}

#[tokio::test]
async fn delayed_create_404_does_not_wipe_uploaded_file() {
    for hold_head in [true, false] {
        for ttl in [Duration::ZERO, Duration::from_secs(60)] {
            for (winner, fold) in [("race.txt", false), ("race.txt", true), ("Race.txt", true)] {
                let rig =
                    Rig::writable_with(|b| uploading(b).metadata_ttl(ttl).case_insensitive(fold))
                        .await;
                let pause = if hold_head {
                    hold_missing_head(&rig)
                } else {
                    rig.backend.pause_before_create()
                };
                let name = path("race.txt");
                let (delayed, ()) = tokio::join!(
                    rig.backend.open(&name, create_options(false)),
                    upload_while_paused(&rig, winner, pause),
                );
                let action = delayed.map(|(_, action)| action);
                assert!(
                    matches!(action, Err(SmbError::Exists)),
                    "hold_head={hold_head}, ttl={ttl:?}, winner={winner}, fold={fold}, got {action:?}"
                );
                assert_eq!(remote(&rig, winner).await.unwrap(), b"important data");
                let file = open_handle(&rig.backend, "race.txt").await;
                assert_eq!(file.read(0, 32).await.unwrap(), "important data");
                file.close().await.unwrap();
                assert_eq!(rig.backend.lookup_keys(), 0);
            }
        }
    }
}

#[tokio::test]
async fn a_late_create_uses_the_existing_file_disposition() {
    for intent in [
        OpenIntent::OpenOrCreate,
        OpenIntent::OverwriteOrCreate,
        OpenIntent::Create,
    ] {
        let rig = Rig::writable_with(uploading).await;
        let pause = rig.backend.pause_before_create();
        let name = path("race.txt");
        let opts = OpenOptions {
            intent,
            ..create_options(intent == OpenIntent::Create)
        };
        let (delayed, ()) = tokio::join!(
            rig.backend.open(&name, opts),
            upload_while_paused(&rig, "Race.txt", pause),
        );
        if opts.directory {
            assert!(matches!(delayed, Err(SmbError::Exists)));
            assert!(remote(&rig, "race.txt/").await.is_none());
            continue;
        }
        let (file, action) = delayed.unwrap();
        if intent == OpenIntent::OpenOrCreate {
            assert_eq!(action, OpenAction::Opened);
            assert_eq!(file.read(0, 32).await.unwrap(), "important data");
        } else {
            assert_eq!(action, OpenAction::Overwritten);
            assert_eq!(file.stat().await.unwrap().end_of_file, 0);
        }
        file.close().await.unwrap();
    }
}

#[tokio::test]
async fn rename_refuses_a_target_uploaded_while_it_waited() {
    for directory in [false, true] {
        let rig = Rig::writable_with(uploading).await;
        let key = if directory { "source/file" } else { "source" };
        put(rig.store(), key, "original").await;
        let pause = if directory {
            rig.backend.pause_after_listing()
        } else {
            hold_missing_head(&rig)
        };
        let (source, target) = (path("source"), path("race.txt"));
        let (renamed, ()) = tokio::join!(
            rig.backend.rename(&source, &target, false),
            upload_while_paused(&rig, "Race.txt", pause),
        );
        assert!(matches!(renamed, Err(SmbError::Exists)));
        sync(&rig.backend).await.unwrap();
        assert_eq!(remote(&rig, key).await.unwrap(), b"original");
        assert_eq!(remote(&rig, "Race.txt").await.unwrap(), b"important data");
    }
}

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
