use super::fixture::put;
use super::moves::{folds_case, path, remote};
use super::share::{Rig, open_handle};
use super::uploads::{held, sync};
use crate::{OpenOptions, ShareBackend};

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
