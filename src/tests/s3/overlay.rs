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

async fn write_file(rig: &Rig, key: &str, data: &[u8]) {
    let file = open_handle(&rig.backend, key).await;
    file.write(0, data).await.unwrap();
    file.close().await.unwrap();
}

#[tokio::test]
async fn deleting_a_twin_leaves_the_other_name_occupied_across_restart() {
    for ttl in [Duration::ZERO, Duration::from_secs(60)] {
        for (removed, kept) in [("README", "readme"), ("readme", "README")] {
            let mut rig = Rig::writable_with(|b| held(b).metadata_ttl(ttl)).await;
            if folds_case(&rig).await {
                return;
            }
            rig.backend.hold_sweeps(true);
            put(rig.store(), removed, "gone").await;
            put(rig.store(), kept, "safe").await;
            rig.backend.unlink(&path(removed)).await.unwrap();
            for restart in [false, true] {
                if restart {
                    rig = rig.restart_with(|b| held(b).metadata_ttl(ttl)).await;
                }
                assert_eq!(remote(&rig, removed).await.unwrap(), b"gone");
                assert!(matches!(
                    rig.backend.open(&path(kept), create_options(false)).await,
                    Err(SmbError::Exists)
                ));
                assert!(matches!(
                    super::moves::all_records(&rig).as_slice(),
                    [crate::s3::record::Record::Tombstone(record)] if record.apart == [removed]
                ));
                let file = open_handle(&rig.backend, kept).await;
                assert_eq!(file.read(0, 8).await.unwrap(), "safe");
                file.close().await.unwrap();
                let root = open_handle(&rig.backend, "").await;
                let rows = root.list_dir(None).await.unwrap();
                assert!(rows.iter().any(|row| row.info.name == kept));
                assert!(!rows.iter().any(|row| row.info.name == removed));
                root.close().await.unwrap();
                assert_eq!(remote(&rig, kept).await.unwrap(), b"safe");
            }
            rig.backend.hold_uploads(false);
            sync(&rig.backend).await.unwrap();
            assert_eq!(remote(&rig, kept).await.unwrap(), b"safe");
        }
    }
}

async fn restore_during_lookup(create: bool) {
    let rig = Rig::writable_with(held).await;
    put(rig.store(), "a", "original").await;
    put(rig.store(), "c", "other").await;
    let (a, b, c) = (path("a"), path("b"), path("c"));
    rig.backend.rename(&a, &b, false).await.unwrap();
    let (ready, resume) = if create {
        rig.backend.pause_before_create()
    } else {
        rig.backend.pause_after_target()
    };
    let (result, ()) = tokio::join!(
        async {
            if create {
                rig.backend
                    .open(&a, create_options(false))
                    .await
                    .map(|_| ())
            } else {
                rig.backend.rename(&c, &a, false).await
            }
        },
        async {
            tokio::time::timeout(Duration::from_secs(5), ready.notified())
                .await
                .unwrap();
            rig.backend.rename(&b, &a, false).await.unwrap();
            resume.notify_one();
        }
    );
    assert!(matches!(result, Err(SmbError::Exists)), "{result:?}");
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "a").await.unwrap(), b"original");
    assert_eq!(remote(&rig, "c").await.unwrap(), b"other");
}

#[tokio::test]
async fn create_refuses_a_name_restored_by_rename() {
    restore_during_lookup(true).await;
}

#[tokio::test]
async fn rename_refuses_a_name_restored_by_rename() {
    restore_during_lookup(false).await;
}

#[tokio::test]
async fn replacing_a_target_that_moved_preserves_its_new_name() {
    let mut rig = Rig::writable_with(held).await;
    put(rig.store(), "a", "source").await;
    make(&mut rig, "b", b"target").await;
    let (ready, resume) = rig.backend.pause_after_target();
    let (a, b, c) = (path("a"), path("b"), path("c"));
    let (result, ()) = tokio::join!(rig.backend.rename(&a, &b, true), async {
        tokio::time::timeout(Duration::from_secs(5), ready.notified())
            .await
            .unwrap();
        rig.backend.rename(&b, &c, false).await.unwrap();
        resume.notify_one();
    });
    result.unwrap();
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    let rig = rig.restart_with(held).await;
    for (key, expected) in [("b", "source"), ("c", "target")] {
        assert_eq!(remote(&rig, key).await.unwrap(), expected.as_bytes());
        let file = open_handle(&rig.backend, key).await;
        assert_eq!(file.read(0, 32).await.unwrap(), expected);
    }
}

async fn sweep_during_rename(directory: bool) {
    for replace in [false, true] {
        let rig = Rig::writable_with(uploading).await;
        rig.backend.hold_sweeps(true);
        let (source, target, dest) = if directory {
            ("src/item", "dst/", "dst/item")
        } else {
            ("src", "dst", "dst")
        };
        put(rig.store(), source, "keep").await;
        put(rig.store(), target, "").await;
        let (src, dst) = (path("src"), path("dst"));
        rig.backend.unlink(&dst).await.unwrap();
        let (ready, resume) = if directory {
            rig.backend.pause_after_listing()
        } else {
            rig.backend.pause_after_target()
        };
        let (result, ()) = tokio::join!(rig.backend.rename(&src, &dst, replace), async {
            tokio::time::timeout(Duration::from_secs(5), ready.notified())
                .await
                .unwrap();
            rig.backend.hold_sweeps(false);
            sync(&rig.backend).await.unwrap();
            assert_eq!(remote(&rig, target).await, None);
            resume.notify_one();
        });
        result.unwrap();
        sync(&rig.backend).await.unwrap();
        assert_eq!(remote(&rig, dest).await.unwrap(), b"keep");
    }
}

#[tokio::test]
async fn a_sweep_of_the_destination_does_not_block_a_file_rename() {
    sweep_during_rename(false).await;
}

#[tokio::test]
async fn a_sweep_of_the_destination_does_not_block_a_directory_rename() {
    sweep_during_rename(true).await;
}

async fn edit_directory(rig: &Rig, marked: bool) {
    if marked {
        put(rig.store(), "D/", "").await;
        put(rig.store(), "d/", "").await;
    }
    put(rig.store(), "D/one", "one").await;
    put(rig.store(), "d/victim", "safe").await;
    let dir = open_handle(&rig.backend, "d").await;
    dir.set_times(crate::FileTimes::all(std::time::SystemTime::now()))
        .await
        .unwrap();
    dir.close().await.unwrap();
}

#[tokio::test]
async fn a_pending_directory_edit_cannot_redirect_a_create() {
    for marked in [false, true] {
        let mut rig = Rig::writable_with(held).await;
        if folds_case(&rig).await {
            return;
        }
        edit_directory(&rig, marked).await;
        make(&mut rig, "D\\victim", b"new").await;
        rig.backend.hold_uploads(false);
        sync(&rig.backend).await.unwrap();
        assert_eq!(remote(&rig, "d/victim").await.unwrap(), b"safe");
        assert_eq!(remote(&rig, "D/victim").await.unwrap(), b"new");
    }
}

#[tokio::test]
async fn a_pending_directory_edit_cannot_redirect_a_move() {
    for marked in [false, true] {
        let rig = Rig::writable_with(held).await;
        if folds_case(&rig).await {
            return;
        }
        edit_directory(&rig, marked).await;
        rig.backend
            .rename(&path("D"), &path("E"), false)
            .await
            .unwrap();
        rig.backend.hold_uploads(false);
        sync(&rig.backend).await.unwrap();
        assert_eq!(remote(&rig, "d/victim").await.unwrap(), b"safe");
        assert_eq!(remote(&rig, "E/one").await.unwrap(), b"one");
        assert_eq!(remote(&rig, "E/victim").await, None);
    }
}

#[tokio::test]
async fn a_pending_file_does_not_mask_a_parent_directory() {
    let mut rig = Rig::writable_with(held).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "D/one", "one").await;
    put(rig.store(), "d", "old").await;
    write_file(&rig, "d", b"changed").await;
    make(&mut rig, "D\\new.txt", b"new").await;
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "D/new.txt").await.unwrap(), b"new");
    assert_eq!(remote(&rig, "d").await.unwrap(), b"changed");
}

#[tokio::test]
async fn pending_metadata_follows_the_spelling_returned_by_a_literal_listing() {
    for twins in [true, false] {
        let rig = Rig::writable_with(held).await;
        if twins && folds_case(&rig).await {
            continue;
        }
        put(rig.store(), "README", "old").await;
        if twins {
            put(rig.store(), "readme", "safe").await;
        }
        write_file(&rig, "README", b"changed").await;
        let root = open_handle(&rig.backend, "").await;
        for uploaded in [false, true] {
            if uploaded {
                rig.backend.hold_uploads(false);
                sync(&rig.backend).await.unwrap();
            }
            for name in ["README", "readme", "ReadMe"] {
                let rows = root.list_dir(Some(name)).await.unwrap();
                assert_eq!(rows.len(), 1);
                let expected = if twins && name == "readme" {
                    ("readme", 4)
                } else {
                    ("README", 7)
                };
                assert_eq!(
                    (rows[0].info.name.as_str(), rows[0].info.end_of_file),
                    expected
                );
            }
        }
    }
}

#[tokio::test]
async fn wildcard_listings_keep_both_spellings_during_a_write() {
    let rig = Rig::writable_with(held).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "README", "old").await;
    put(rig.store(), "readme", "safe").await;
    write_file(&rig, "README", b"changed").await;
    let root = open_handle(&rig.backend, "").await;
    for uploaded in [false, true] {
        if uploaded {
            rig.backend.hold_uploads(false);
            sync(&rig.backend).await.unwrap();
        }
        let rows = root.list_dir(None).await.unwrap();
        let names: Vec<_> = rows
            .iter()
            .filter(|row| row.info.name.eq_ignore_ascii_case("readme"))
            .map(|row| (row.info.name.as_str(), row.info.end_of_file))
            .collect();
        assert_eq!(names, [("README", 7), ("readme", 4)]);
    }
}

#[tokio::test]
async fn directory_handles_only_list_their_own_pending_children() {
    let mut rig = Rig::writable_with(held).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "D/one", "one").await;
    put(rig.store(), "d/two", "two").await;
    let upper = open_handle(&rig.backend, "D").await;
    let lower = open_handle(&rig.backend, "d").await;
    make(&mut rig, "d\\child", b"child").await;
    for uploaded in [false, true] {
        if uploaded {
            rig.backend.hold_uploads(false);
            sync(&rig.backend).await.unwrap();
        }
        for pattern in [None, Some("child")] {
            for (dir, expected) in [(&upper, false), (&lower, true)] {
                let rows = dir.list_dir(pattern).await.unwrap();
                assert_eq!(rows.iter().any(|row| row.info.name == "child"), expected);
            }
        }
    }
}

fn identical_head() -> super::proxy::Reply {
    super::proxy::Reply::new(200, "")
        .declaring(4)
        .header("Last-Modified", super::fixture::OLD)
        .header("ETag", "\"equal\"")
}

#[tokio::test]
async fn an_incomplete_listing_cannot_join_two_exact_keys() {
    let rig = Rig::writable_with(|b| held(b).metadata_ttl(Duration::ZERO)).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "D/item", "same").await;
    put(rig.store(), "d/item", "same").await;
    let upper = open_handle(&rig.backend, "D/item").await;
    rig.proxy.inject(
        |s| s.method == "HEAD" && s.target.ends_with("/item"),
        Fault::Reply(identical_head()),
        usize::MAX,
    );
    for token in 1..=100 {
        let page = format!(
            "<ListBucketResult><IsTruncated>true</IsTruncated>\
             <NextContinuationToken>{token}</NextContinuationToken></ListBucketResult>"
        );
        rig.proxy.inject(
            |s| s.has_param("delimiter") && !s.has_param("prefix"),
            Fault::Reply(super::proxy::Reply::new(200, page)),
            1,
        );
    }
    let lower = open_handle(&rig.backend, "d/item").await;
    assert_eq!(super::share::listings(&rig.proxy), 100);
    lower.write(0, b"changed").await.unwrap();
    assert_eq!(upper.read(0, 16).await.unwrap(), "same");
    assert_eq!(lower.read(0, 16).await.unwrap(), "changed");
}

#[tokio::test]
async fn an_edit_during_head_keeps_aliases_together_and_twins_separate() {
    for folds in [true, false] {
        let rig = Rig::writable_with(|b| held(b).metadata_ttl(Duration::ZERO)).await;
        if !folds && folds_case(&rig).await {
            continue;
        }
        put(rig.store(), "README", "same").await;
        if !folds {
            put(rig.store(), "readme", "same").await;
        }
        let upper = open_handle(&rig.backend, "README").await;
        let lower_head =
            |s: &super::proxy::Seen| s.method == "HEAD" && s.target.ends_with("/readme");
        let release = Arc::new(Notify::new());
        rig.proxy.inject(
            lower_head,
            Fault::HoldReply(release.clone(), identical_head()),
            1,
        );
        rig.proxy.inject(
            |s| s.method == "HEAD" && s.target.to_lowercase().ends_with("/readme"),
            Fault::Reply(identical_head()),
            usize::MAX,
        );
        let (lower, ()) = tokio::join!(open_handle(&rig.backend, "readme"), async {
            super::share::wait_for_requests(&rig.proxy, 1, lower_head).await;
            upper.write(0, b"changed").await.unwrap();
            release.notify_one();
        });
        assert_eq!(rig.backend.overlay_len(), if folds { 1 } else { 2 });
        assert_eq!(
            lower.stat().await.unwrap().end_of_file,
            if folds { 7 } else { 4 }
        );
        if folds {
            assert_eq!(lower.read(0, 16).await.unwrap(), "changed");
        }
    }
}

async fn replace_case_twin(stored: bool) {
    let mut rig = Rig::writable_with(held).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "README", "upper").await;
    put(rig.store(), "readme", "lower").await;
    if stored {
        put(rig.store(), "other", "replacement").await;
    } else {
        make(&mut rig, "other", b"replacement").await;
    }
    rig.backend
        .rename(&path("other"), &path("readme"), true)
        .await
        .unwrap();

    let root = open_handle(&rig.backend, "").await;
    let rows = root.list_dir(Some("README")).await.unwrap();
    let upper = open_handle(&rig.backend, "README").await;
    assert_eq!(upper.read(0, 32).await.unwrap(), "upper");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].info.name, "README");
    upper.close().await.unwrap();
    rig.backend.unlink(&path("README")).await.unwrap();
    let lower = open_handle(&rig.backend, "readme").await;
    assert_eq!(lower.read(0, 32).await.unwrap(), "replacement");
    lower.close().await.unwrap();
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "README").await, None);
    assert_eq!(remote(&rig, "readme").await.unwrap(), b"replacement");
}

#[tokio::test]
async fn replacing_a_case_twin_with_a_stored_file_preserves_its_sibling() {
    replace_case_twin(true).await;
}

#[tokio::test]
async fn replacing_a_case_twin_with_a_new_file_preserves_its_sibling() {
    replace_case_twin(false).await;
}

#[tokio::test]
async fn replacing_a_case_twin_leaves_the_directory_available_for_creates() {
    let mut rig = Rig::writable_with(held).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "D/", "").await;
    put(rig.store(), "d", "old").await;
    put(rig.store(), "other", "replacement").await;
    rig.backend
        .rename(&path("other"), &path("d"), true)
        .await
        .unwrap();
    make(&mut rig, "D\\new.txt", b"new").await;
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "D/new.txt").await.unwrap(), b"new");
    assert_eq!(remote(&rig, "d").await.unwrap(), b"replacement");
}

#[tokio::test]
async fn a_listing_keeps_an_edited_file_beside_a_directory_with_a_new_child() {
    let mut rig = Rig::writable_with(held).await;
    if super::dirs::folds(&rig).await {
        return;
    }
    put(rig.store(), "D/", "").await;
    put(rig.store(), "d", "old").await;
    write_file(&rig, "d", b"edited").await;
    make(&mut rig, "D\\new.txt", b"new").await;
    let root = open_handle(&rig.backend, "").await;
    let rows = root.list_dir(None).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].info.name, "D");
    assert!(rows[0].info.is_directory);
    assert_eq!(rows[1].info.name, "d");
    assert_eq!(rows[1].info.end_of_file, 6);
}

#[tokio::test]
async fn a_listing_keeps_an_edited_directory_beside_one_with_a_new_child() {
    let mut rig = Rig::writable_with(held).await;
    if super::dirs::folds(&rig).await {
        return;
    }
    put(rig.store(), "D/", "").await;
    put(rig.store(), "d/", "").await;
    let dir = open_handle(&rig.backend, "D").await;
    let times = crate::FileTimes::all(std::time::UNIX_EPOCH);
    dir.set_times(times).await.unwrap();
    make(&mut rig, "d\\new.txt", b"new").await;
    let root = open_handle(&rig.backend, "").await;
    let rows = root.list_dir(None).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].info.name, "D");
    assert_eq!(rows[0].info.last_write_time, times.last_write_time.unwrap());
    assert_eq!(rows[1].info.name, "d");
    assert_ne!(rows[1].info.last_write_time, rows[0].info.last_write_time);
}

#[tokio::test]
async fn a_listing_keeps_both_directories_implied_by_pending_children() {
    let mut rig = Rig::writable_with(|b| held(b).metadata_ttl(Duration::ZERO)).await;
    if folds_case(&rig).await {
        return;
    }
    put(rig.store(), "D/", "").await;
    put(rig.store(), "d/", "").await;
    make(&mut rig, "D\\a", b"a").await;
    make(&mut rig, "d\\b", b"b").await;
    super::share::answer_listing(&rig.proxy, "", super::share::listing_reply(&[], &[]));
    let root = open_handle(&rig.backend, "").await;
    let rows = root.list_dir(None).await.unwrap();
    let names: Vec<_> = rows.iter().map(|row| row.info.name.as_str()).collect();
    assert_eq!(names, ["D", "d"]);
}

#[tokio::test]
async fn directory_aliases_share_times_and_disappear_together_on_unlink() {
    for folds in [true, false] {
        let rig = Rig::writable_with(|b| held(b).metadata_ttl(Duration::ZERO)).await;
        if !folds && super::dirs::folds(&rig).await {
            continue;
        }
        put(rig.store(), "DIR/", "").await;
        if folds {
            rig.proxy.inject(
                |s| s.method == "GET" && s.query().contains("prefix=dir%2F"),
                Fault::Reply(super::share::listing_reply(&[("dir/", 0)], &[])),
                usize::MAX,
            );
        } else {
            put(rig.store(), "dir/", "").await;
        }
        let upper = open_handle(&rig.backend, "DIR").await;
        let lower = open_handle(&rig.backend, "dir").await;
        let times = crate::FileTimes::all(std::time::UNIX_EPOCH);
        upper.set_times(times).await.unwrap();
        assert_eq!(
            lower.stat().await.unwrap().last_write_time == times.last_write_time.unwrap(),
            folds
        );
        rig.backend.unlink(&path("DIR")).await.unwrap();
        let root = open_handle(&rig.backend, "").await;
        let rows = root.list_dir(None).await.unwrap();
        if folds {
            assert!(rows.is_empty());
            for name in ["DIR", "dir"] {
                assert!(matches!(
                    rig.backend.open(&path(name), OpenOptions::default()).await,
                    Err(SmbError::NotFound)
                ));
                assert!(root.list_dir(Some(name)).await.unwrap().is_empty());
            }
        } else {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].info.name, "dir");
        }
    }
}

#[tokio::test]
async fn a_directory_with_a_deferred_marker_accepts_folded_lookups() {
    let rig = Rig::writable_with(held).await;
    put(rig.store(), "d", "old").await;
    rig.backend.unlink(&path("d")).await.unwrap();
    let (dir, _) = rig
        .backend
        .open(&path("D"), create_options(true))
        .await
        .unwrap();
    dir.close().await.unwrap();
    assert_eq!(remote(&rig, "D/").await, None);

    let root = open_handle(&rig.backend, "").await;
    let rows = root.list_dir(Some("d")).await.unwrap();
    let missing = rig
        .backend
        .open(&path("d/missing.txt"), OpenOptions::default())
        .await;
    let child = rig
        .backend
        .open(&path("d/child.txt"), create_options(false))
        .await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].info.name, "D");
    assert!(rows[0].info.is_directory);
    assert!(matches!(missing, Err(SmbError::NotFound)));
    let (child, action) = child.unwrap();
    assert_eq!(action, OpenAction::Created);
    child.close().await.unwrap();
    rig.backend.hold_uploads(false);
    sync(&rig.backend).await.unwrap();
    assert_eq!(remote(&rig, "D/child.txt").await.unwrap(), b"");
}
