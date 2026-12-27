use std::time::Duration;

use super::fixture::put;
use super::moves::{folds_case, make, path, remote};
use super::share::{Rig, listings, open_handle, wait_until};
use super::uploads::{held, sync};
use super::writes::create_options;
use crate::{OpenOptions, ShareBackend, SmbError};

#[tokio::test]
async fn recreated_dir_other_case_skips_dead_row() {
    for ttl in [Duration::ZERO, Duration::from_secs(3600)] {
        let mut rig = Rig::writable_with(|b| held(b).metadata_ttl(ttl)).await;
        if folds_case(&rig).await {
            return;
        }
        put(rig.store(), "foo", b"old").await;
        put(rig.store(), "dir/", b"").await;
        rig.backend.hold_sweeps(true);
        rig.backend.unlink(&path("dir")).await.unwrap();
        rig.backend.unlink(&path("foo")).await.unwrap();
        let (dir, _) = rig
            .backend
            .open(&path("DIR"), create_options(true))
            .await
            .unwrap();
        dir.close().await.unwrap();
        make(&mut rig, "DIR\\file.txt", b"child").await;
        make(&mut rig, "FOO", b"new").await;
        rig.backend.hold_uploads(false);
        wait_until("both files leave the overlay", || {
            rig.backend.overlay_len() == 0
        })
        .await;
        assert!(remote(&rig, "dir/").await.is_some());
        assert_eq!(remote(&rig, "foo").await.unwrap(), b"old");
        assert_eq!(remote(&rig, "DIR/file.txt").await.unwrap(), b"child");
        assert_eq!(remote(&rig, "FOO").await.unwrap(), b"new");

        let root = open_handle(&rig.backend, "").await;
        let rows = root.list_dir(None).await.unwrap();
        assert!(rows.iter().any(|row| row.info.name == "DIR"));
        assert!(!rows.iter().any(|row| row.info.name == "dir"));
        let before = listings(&rig.proxy);
        for (name, expected) in [("dir", "DIR"), ("foo", "FOO")] {
            let (handle, _) = rig
                .backend
                .open(&path(name), OpenOptions::default())
                .await
                .unwrap_or_else(|e| panic!("open {name} with ttl {ttl:?}: {e:?}"));
            assert_eq!(handle.stat().await.unwrap().name, expected);
            handle.close().await.unwrap();
            let matches = root.list_dir(Some(name)).await.unwrap();
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].info.name, expected);
            assert!(matches!(
                rig.backend
                    .open(&path(name), create_options(name == "dir"))
                    .await,
                Err(SmbError::Exists)
            ));
        }
        assert_eq!(listings(&rig.proxy) > before, ttl.is_zero());
        assert_eq!(rig.smb.contents("dir\\file.txt", 32).await, b"child");
        let child = open_handle(&rig.backend, "DIR/file.txt").await;
        let parent = open_handle(&rig.backend, "dir").await;
        assert_eq!(parent.stat().await.unwrap().name, "DIR");
        parent.close().await.unwrap();
        child.close().await.unwrap();
        root.close().await.unwrap();
        rig.backend.hold_sweeps(false);
        sync(&rig.backend).await.unwrap();
        assert!(remote(&rig, "dir/").await.is_none());
        assert!(remote(&rig, "foo").await.is_none());
    }
}
