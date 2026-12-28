//! A pending link stays visible until its last open closes and unlink finishes.

use smb_server::wire::messages::FileId;
use smb_server::{Share, SmbServer, ntstatus};
use tempfile::tempdir;
use tokio::sync::Semaphore;

use crate::common::client::*;
use crate::common::durable::{SignIn, contexts, dhnq, durable_reply, lease_v1, user_client};
use crate::common::instances::Instance;
use crate::common::lease::{
    LEASE_HANDLE_CACHING, LEASE_READ_CACHING, lease_reply, leased, rqls_v1,
};
use crate::instances;

const ACCESS: u32 = RW | DELETE;

#[cfg(feature = "encryption")]
async fn cloned_encrypted_unlink_open_preserves_replacement() {
    use smb_server::ShareBackend;

    let td = tempdir().unwrap();
    let (inner, counters) = Probe::new(td.path(), Counters::default());
    let backend = encrypted_over(inner).await;
    let server = Server::start(
        SmbServer::builder()
            .share(Share::new("share", backend.clone()).public())
            .share(Share::new("other", backend.clone()).public()),
    )
    .await;
    let mut a = server.client().await;
    let mut b = Client::connect_with(server.addr, None, [2; 16], "other").await;
    let name = "x".repeat(150);
    let create = Create {
        name: &name,
        access: ACCESS,
        disposition: FILE_CREATE,
        ..Create::default()
    };
    let original = a.create(create.clone()).await.unwrap().file_id;
    assert_eq!(a.set_delete(original, true).await, 0);

    let other = b.open(&name, ACCESS, SHARE_ALL).await.unwrap();
    assert_eq!(b.rename(other, "saved", false).await, 0);
    b.close(other).await;
    let replacement = b.create(create).await.unwrap().file_id;
    assert_eq!(b.write(replacement, 0, b"new").await.unwrap(), 3);
    b.close(replacement).await;
    a.close(original).await;

    let opens = Counters::get(&counters.opens);
    let alias = name.to_uppercase().parse().unwrap();
    let entry = backend.resolve_path(&alias).await.unwrap();
    assert_ne!(entry.entry_index, 0);
    let relisted = Counters::get(&counters.opens) != opens;
    let reopened = a.open(&name, RW, SHARE_ALL).await.unwrap();
    assert_eq!(a.read(reopened, 0, 3).await.unwrap(), b"new");
    a.close(reopened).await;
    assert!(
        !relisted,
        "a stale close discarded the replacement's cached name"
    );
}

async fn single_share_rename_vs_closing_delete() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"new").unwrap();
    std::fs::write(root.join("target"), b"old").unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            unlink_gate: Some(Semaphore::new(0)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let source = a.open("source", ACCESS, SHARE_ALL).await.unwrap();
    let target = b.open("target", ACCESS, SHARE_ALL).await.unwrap();
    assert_eq!(b.set_delete(target, true).await, 0);

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(b.close(target), async {
            counters.unlink_started.notified().await;
            assert_eq!(
                a.open("target", ACCESS, SHARE_ALL).await,
                Err(ntstatus::STATUS_DELETE_PENDING)
            );
            counters
                .fail_resolution
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                a.rename(source, "target", true).await,
                ntstatus::STATUS_DELETE_PENDING
            );
            assert!(
                !counters
                    .fail_resolution
                    .load(std::sync::atomic::Ordering::SeqCst)
            );
            assert_eq!(
                a.rename(source, "target", true).await,
                ntstatus::STATUS_DELETE_PENDING
            );
            let path = root.join("target");
            let original = std::fs::metadata(&path).unwrap().permissions();
            let mut readonly = original.clone();
            readonly.set_readonly(true);
            std::fs::set_permissions(&path, readonly).unwrap();
            assert_eq!(
                a.rename(source, "target", true).await,
                ntstatus::STATUS_ACCESS_DENIED
            );
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(".", root.join("alias")).unwrap();
                assert_eq!(
                    a.rename(source, "alias\\target", true).await,
                    ntstatus::STATUS_ACCESS_DENIED
                );
            }
            std::fs::set_permissions(&path, original).unwrap();
            std::fs::rename(&path, root.join("away")).unwrap();
            assert_eq!(
                a.rename(source, "target", true).await,
                ntstatus::STATUS_DELETE_PENDING
            );
            std::fs::rename(root.join("away"), &path).unwrap();
            assert_eq!(Counters::get(&counters.renames), 0);
            counters.unlink_gate.as_ref().unwrap().add_permits(1);
        });
    })
    .await
    .expect("rename must return while unlink_open is blocked");

    assert_eq!(std::fs::read(root.join("source")).unwrap(), b"new");
    assert!(!root.join("target").exists());
    assert_eq!(a.rename(source, "target", true).await, 0);
    a.close(source).await;
    assert!(!root.join("source").exists());
    assert_eq!(std::fs::read(root.join("target")).unwrap(), b"new");
}

async fn single_share_rename_vs_closing_delete_queued_behind_create() {
    queued_rename_over_closing_target(false).await;
}

async fn queued_hard_link_rename_keeps_the_target_pending_until_last_close() {
    queued_rename_over_closing_target(true).await;
}

async fn queued_rename_over_closing_target(hard_link: bool) {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"new").unwrap();
    if hard_link {
        std::fs::hard_link(root.join("source"), root.join("target")).unwrap();
    } else {
        std::fs::write(root.join("target"), b"old").unwrap();
    }
    std::fs::write(root.join("sibling"), b"x").unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            open_gate: Some(Semaphore::new(2)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let mut maker = server.client().await;
    let source = a.open("source", ACCESS, SHARE_ALL).await.unwrap();
    let target = b
        .open_with_options("target", ACCESS, FILE_DELETE_ON_CLOSE)
        .await
        .unwrap();

    let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (sibling, status) = tokio::join!(maker.open("sibling", ACCESS, SHARE_ALL), async {
            assert!(eventually(|| Counters::get(&counters.open_attempts) == 3).await);
            // The rename reads the case policy before it queues for the write lock.
            let checks = Counters::get(&counters.capability_checks);
            let (status, ()) = tokio::join!(a.rename(source, "target", true), async {
                assert!(eventually(|| Counters::get(&counters.capability_checks) > checks).await);
                tokio::join!(b.close(target), async {
                    assert!(eventually(|| Counters::get(&counters.closes) == 1).await);
                    assert_eq!(Counters::get(&counters.renames), 0);
                    let original = if hard_link { b"new" } else { b"old" };
                    assert_eq!(std::fs::read(root.join("target")).unwrap(), original);
                    // Release CREATE and allow the rename to inspect the target.
                    counters.open_gate.as_ref().unwrap().add_permits(2);
                });
            });
            status
        });
        maker.close(sibling.unwrap()).await;
        status
    })
    .await
    .expect("the queued rename and close must finish");

    if hard_link {
        assert_eq!(status, 0);
        assert!(!root.join("source").exists());
        assert_eq!(std::fs::read(root.join("target")).unwrap(), b"new");
        assert_eq!(a.read(source, 0, 3).await.unwrap(), b"new");
        assert_eq!(reported_delete_pending(&mut a, source).await, (true, true));
        a.close(source).await;
        assert!(!root.join("target").exists());
        return;
    }
    assert_eq!(status, ntstatus::STATUS_DELETE_PENDING);
    assert_eq!(Counters::get(&counters.renames), 0);
    assert_eq!(std::fs::read(root.join("source")).unwrap(), b"new");
    assert!(!root.join("target").exists());
    assert_eq!(a.rename(source, "target", true).await, 0);
    a.close(source).await;
    assert!(!root.join("source").exists());
    assert_eq!(std::fs::read(root.join("target")).unwrap(), b"new");
}

async fn hard_link_rename_merges_a_disposition_set_during_replacement() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("a"), b"data").unwrap();
    std::fs::hard_link(root.join("a"), root.join("b")).unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            rename_gate: Some(Semaphore::new(0)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut first = server.client().await;
    let mut second = server.client().await;
    let source = first.open("a", ACCESS, SHARE_ALL).await.unwrap();
    let other = second.open("a", ACCESS, SHARE_ALL).await.unwrap();
    let target = second.open("b", ACCESS, SHARE_ALL).await.unwrap();
    assert_eq!(second.set_delete(target, true).await, 0);
    let (status, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(first.rename(source, "b", true), async {
            assert!(eventually(|| Counters::get(&counters.renames) == 1).await);
            assert_eq!(second.set_delete(other, true).await, 0);
            counters.rename_gate.as_ref().unwrap().add_permits(2);
        })
    })
    .await
    .expect("disposition must complete while rename is blocked");
    assert_eq!(status, 0);
    assert!(!root.join("a").exists());
    second.close(target).await;
    second.close(other).await;
    assert!(root.join("b").exists());
    first.close(source).await;
    assert!(!root.join("b").exists());

    let create = |name| Create {
        name,
        access: ACCESS,
        disposition: FILE_CREATE,
        ..Create::default()
    };
    let recreated = first.create(create("b")).await.unwrap().file_id;
    first.close(recreated).await;
    let replacement = first.create(create("a")).await.unwrap().file_id;
    assert_eq!(first.rename(replacement, "b", true).await, 0);
    first.close(replacement).await;
}

async fn hard_links_keep_separate_dispositions() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("a"), b"data").unwrap();
    std::fs::hard_link(root.join("a"), root.join("b")).unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let a = c.open("a", ACCESS, SHARE_ALL).await.unwrap();
    let b = c.open("b", ACCESS, SHARE_ALL).await.unwrap();
    assert_eq!(c.set_delete(a, true).await, 0);
    assert_eq!(c.set_delete(b, true).await, 0);
    assert_eq!(reported_delete_pending(&mut c, a).await, (true, true));
    assert_eq!(reported_delete_pending(&mut c, b).await, (true, true));
    assert_eq!(
        c.rename(a, "moved", false).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(c.set_delete(b, false).await, 0);
    assert_eq!(reported_delete_pending(&mut c, a).await, (true, true));
    assert_eq!(reported_delete_pending(&mut c, b).await, (false, false));
    let again = c.open("b", ACCESS, SHARE_ALL).await.unwrap();
    c.close(a).await;
    assert!(!root.join("a").exists());
    assert_eq!(c.read(b, 0, 4).await.unwrap(), b"data");
    c.close(again).await;
    c.close(b).await;
    assert_eq!(std::fs::read(root.join("b")).unwrap(), b"data");
}

#[cfg(unix)]
async fn deleting_a_symlink_leaves_its_target_intact() {
    let td = tempdir().unwrap();
    let root = td.path();
    let link = root.join("sub/up");
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("t"), b"data").unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;

    for options in [0, FILE_DELETE_ON_CLOSE] {
        std::os::unix::fs::symlink("../t", &link).unwrap();
        let file = c
            .open_with_options("sub\\up", ACCESS, options)
            .await
            .unwrap();
        if options == 0 {
            assert_eq!(c.set_delete(file, true).await, 0);
        }
        assert!(link.is_symlink());
        c.close(file).await;
        assert!(!link.is_symlink());
        assert_eq!(std::fs::read(root.join("t")).unwrap(), b"data");
    }
}

async fn delete_on_close_waits_only_for_opens_of_the_same_link() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("a"), b"data").unwrap();
    std::fs::hard_link(root.join("a"), root.join("b")).unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let a = c.open("a", ACCESS, SHARE_ALL).await.unwrap();
    let b = c.open("b", ACCESS, SHARE_ALL).await.unwrap();
    let flagged = c
        .open_with_options("a", ACCESS, FILE_DELETE_ON_CLOSE)
        .await
        .unwrap();
    c.close(flagged).await;
    assert!(root.join("a").exists());
    assert_eq!(reported_delete_pending(&mut c, a).await, (true, true));
    assert_eq!(reported_delete_pending(&mut c, b).await, (false, false));
    c.close(a).await;
    assert!(!root.join("a").exists());
    c.close(b).await;
    assert_eq!(std::fs::read(root.join("b")).unwrap(), b"data");
}

async fn file_stays_until_the_last_open_closes() {
    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;

    let fa = a.open("f.txt", ACCESS, SHARE_ALL).await.unwrap();
    let fb = b.open("f.txt", ACCESS, SHARE_ALL).await.unwrap();
    assert_eq!(a.set_delete(fa, true).await, 0);
    assert_eq!(
        b.open("f.txt", FILE_READ_DATA, SHARE_ALL).await,
        Err(ntstatus::STATUS_DELETE_PENDING)
    );
    assert_eq!(
        b.create(Create {
            name: "f.txt",
            disposition: FILE_CREATE,
            ..Create::default()
        })
        .await
        .unwrap_err(),
        ntstatus::STATUS_DELETE_PENDING
    );

    a.close(fa).await;
    assert!(path.exists(), "removed while another open remains");
    assert_eq!(b.read(fb, 0, 4).await.unwrap(), b"data");
    assert_eq!(
        a.open("f.txt", FILE_READ_DATA, SHARE_ALL).await,
        Err(ntstatus::STATUS_DELETE_PENDING)
    );
    b.close(fb).await;
    assert!(!path.exists());
    assert_eq!(
        a.open("f.txt", FILE_READ_DATA, SHARE_ALL).await,
        Err(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
    );
}

async fn clearing_the_disposition_through_another_open_keeps_the_file() {
    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;

    let fa = a.open("f.txt", ACCESS, SHARE_ALL).await.unwrap();
    let fb = b.open("f.txt", ACCESS, SHARE_ALL).await.unwrap();
    assert_eq!(a.set_delete(fa, true).await, 0);
    assert_eq!(b.set_delete(fb, false).await, 0);
    a.close(fa).await;
    b.close(fb).await;
    assert!(path.exists());
}

async fn delete_on_close_waits_for_the_other_opens() {
    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;

    let fb = b.open("f.txt", FILE_READ_DATA, SHARE_ALL).await.unwrap();
    let fa = a
        .create(Create {
            name: "f.txt",
            access: ACCESS,
            options: FILE_DELETE_ON_CLOSE,
            ..Create::default()
        })
        .await
        .unwrap()
        .file_id;
    // Until the flagged open closes the file is not delete-pending.
    let other = b.open("f.txt", FILE_READ_DATA, SHARE_ALL).await.unwrap();
    b.close(other).await;

    a.close(fa).await;
    assert!(path.exists());
    assert_eq!(
        a.open("f.txt", FILE_READ_DATA, SHARE_ALL).await,
        Err(ntstatus::STATUS_DELETE_PENDING)
    );
    b.close(fb).await;
    assert!(!path.exists());
}

async fn delete_on_close_breaks_handle_lease() {
    const RH: u32 = LEASE_READ_CACHING | LEASE_HANDLE_CACHING;
    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    let second = td.path().join("f2.txt");
    std::fs::write(&path, b"data").unwrap();
    std::fs::write(&second, b"data").unwrap();
    let (backend, counters) = Probe::new(td.path(), Counters::default());
    let server = Server::start(
        SmbServer::builder()
            .user("alice", "password")
            .share(Share::new("share", backend).public()),
    )
    .await;
    let mut a = user_client(server.addr, SignIn::default()).await;
    let mut b = server.client().await;

    let key = [0xA1; 16];
    let held = a.create(leased("f.txt", rqls_v1(key, RH))).await.unwrap();
    assert_eq!(lease_reply(&held).unwrap().state, RH);
    let flagged = b
        .open_with_options("f.txt", DELETE, FILE_DELETE_ON_CLOSE)
        .await
        .unwrap();
    assert!(a.drain_breaks().await.is_empty());
    b.close(flagged).await;
    let notice = a
        .next_break(std::time::Duration::from_secs(5))
        .await
        .expect("handle lease break on close");
    assert_eq!(notice.lease_key, key);
    assert_eq!(notice.current_lease_state, RH);
    assert_eq!(notice.new_lease_state, LEASE_READ_CACHING);
    assert_eq!(a.ack(key, LEASE_READ_CACHING).await, 0);
    assert!(path.exists());
    a.close(held.file_id).await;
    assert!(!path.exists());

    let durable = a
        .create(leased(
            "f2.txt",
            contexts(&[lease_v1([0xA2; 16], RH), dhnq()]),
        ))
        .await
        .unwrap();
    assert_eq!(lease_reply(&durable).unwrap().state, RH);
    assert!(durable_reply(&durable).is_some());
    assert_eq!(a.logoff().await, 0);
    drop(a);
    let handles = || Counters::get(&counters.opens) - Counters::get(&counters.closes);
    assert_eq!(handles(), 1, "durable handle kept after disconnect");
    let flagged = b
        .open_with_options("f2.txt", DELETE, FILE_DELETE_ON_CLOSE)
        .await
        .unwrap();
    assert_eq!(handles(), 2);
    b.close(flagged).await;
    assert!(eventually(|| handles() == 0 && !second.exists()).await);
}

async fn delete_on_close_of_a_read_only_file_leaves_it_whole() {
    let td = tempdir().unwrap();
    let path = td.path().join("ro.txt");
    std::fs::write(&path, b"keep").unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&path, perms).unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let status = c
        .create(Create {
            name: "ro.txt",
            access: RW | DELETE,
            disposition: FILE_OVERWRITE_IF,
            options: FILE_DELETE_ON_CLOSE,
            ..Create::default()
        })
        .await
        .unwrap_err();
    assert_eq!(status, ntstatus::STATUS_CANNOT_DELETE);
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");
}

#[cfg(unix)]
async fn deletion_rechecks_the_parent_after_open() {
    use std::fs::{Permissions, set_permissions};
    use std::os::unix::fs::PermissionsExt;

    if rustix::process::geteuid().is_root() {
        return;
    }
    const DISPOSITION_EX: u8 = 0x40;
    let td = tempdir().unwrap();
    let path = td.path().join("file");
    std::fs::write(&path, b"keep").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let id = c.open("file", ACCESS, SHARE_ALL).await.unwrap();
    let request = Create {
        name: "file",
        access: ACCESS,
        disposition: FILE_OVERWRITE_IF,
        options: FILE_DELETE_ON_CLOSE,
        ..Create::default()
    };
    let delete = 1u32.to_le_bytes().to_vec();
    set_permissions(td.path(), Permissions::from_mode(0o555)).unwrap();
    let overwrite = c.create(request).await;
    let mark = c.set_info(id, DISPOSITION_EX, delete.clone()).await;
    let pending = reported_delete_pending(&mut c, id).await;
    set_permissions(td.path(), Permissions::from_mode(0o755)).unwrap();
    assert_eq!(overwrite.unwrap_err(), ntstatus::STATUS_ACCESS_DENIED);
    assert_eq!(mark, ntstatus::STATUS_ACCESS_DENIED);
    assert_eq!(pending, (false, false));
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    assert_eq!(
        c.set_info(id, DISPOSITION_EX, vec![1]).await,
        ntstatus::STATUS_INFO_LENGTH_MISMATCH
    );
    assert_eq!(
        c.set_info(id, DISPOSITION_EX, vec![3, 0, 0, 0]).await,
        ntstatus::STATUS_NOT_SUPPORTED
    );
    assert_eq!(c.set_info(id, DISPOSITION_EX, delete).await, 0);
    assert_eq!(reported_delete_pending(&mut c, id).await, (true, true));
    assert_eq!(c.set_info(id, DISPOSITION_EX, vec![0; 4]).await, 0);
    c.close(id).await;
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");

    let created = c
        .create(Create {
            name: "new",
            access: ACCESS,
            disposition: FILE_CREATE,
            options: FILE_DELETE_ON_CLOSE,
            ..Create::default()
        })
        .await
        .unwrap();
    c.close(created.file_id).await;
    assert!(!td.path().join("new").exists());
}

/// DeletePending as FileStandardInformation and FileAllInformation report it.
async fn reported_delete_pending(c: &mut Client, file_id: FileId) -> (bool, bool) {
    let standard = c
        .query_file_info(file_id, FILE_STANDARD_INFORMATION)
        .await
        .unwrap();
    let all = c
        .query_file_info(file_id, FILE_ALL_INFORMATION)
        .await
        .unwrap();
    (standard[20] != 0, all[40 + 20] != 0)
}

async fn query_info_reports_delete_pending_on_every_open<I: Instance>() {
    let td = tempdir().unwrap();
    I::file(td.path(), "f.txt", b"data").await;
    let server = Server::public(I::at(td.path()).await).await;
    let mut a = server.client().await;
    let mut b = server.client().await;

    let fa = a.open("f.txt", ACCESS, SHARE_ALL).await.unwrap();
    let fb = b.open("f.txt", ACCESS, SHARE_ALL).await.unwrap();
    assert_eq!(reported_delete_pending(&mut b, fb).await, (false, false));
    assert_eq!(a.set_delete(fa, true).await, 0);
    assert_eq!(reported_delete_pending(&mut a, fa).await, (true, true));
    assert_eq!(reported_delete_pending(&mut b, fb).await, (true, true));
    assert_eq!(a.set_delete(fa, false).await, 0);
    assert_eq!(reported_delete_pending(&mut b, fb).await, (false, false));
    a.close(fa).await;
    b.close(fb).await;
}

#[cfg(target_os = "linux")]
async fn delete_on_close_keeps_a_directory_with_hidden_entries() {
    let td = tempdir().unwrap();
    std::fs::create_dir(td.path().join("d")).unwrap();
    std::fs::write(td.path().join("d").join("a:b"), b"x").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let dir = |options| Create {
        name: "d",
        access: RW | DELETE,
        options: FILE_DIRECTORY_FILE | options,
        ..Create::default()
    };

    let fa = a.create(dir(FILE_DELETE_ON_CLOSE)).await.unwrap().file_id;
    let fb = b.create(dir(0)).await.unwrap().file_id;
    a.close(fa).await;
    // The directory is not empty, so closing the delete-on-close open
    // leaves it as it was.
    let again = a.create(dir(0)).await.unwrap().file_id;
    a.close(again).await;
    b.close(fb).await;
    assert!(td.path().join("d").join("a:b").exists());
}

instances! {
    both: [
        query_info_reports_delete_pending_on_every_open,
    ],
    plain_only: [
        hard_links_keep_separate_dispositions,
        hard_link_rename_merges_a_disposition_set_during_replacement,
        #[cfg(unix)] deleting_a_symlink_leaves_its_target_intact,
        delete_on_close_waits_only_for_opens_of_the_same_link,
        file_stays_until_the_last_open_closes,
        single_share_rename_vs_closing_delete,
        single_share_rename_vs_closing_delete_queued_behind_create,
        queued_hard_link_rename_keeps_the_target_pending_until_last_close,
        clearing_the_disposition_through_another_open_keeps_the_file,
        delete_on_close_waits_for_the_other_opens,
        delete_on_close_breaks_handle_lease,
        delete_on_close_of_a_read_only_file_leaves_it_whole,
        #[cfg(unix)] deletion_rechecks_the_parent_after_open,
        #[cfg(target_os = "linux")] delete_on_close_keeps_a_directory_with_hidden_entries,
    ],
    encrypted_only: [
        cloned_encrypted_unlink_open_preserves_replacement,
    ],
}
