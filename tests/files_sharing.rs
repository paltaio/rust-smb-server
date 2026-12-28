//! ShareAccess between opens of one file, on one or several connections.

mod common;

use std::time::Duration;

use common::client::*;
use common::lease::{RWH, lease_reply, leased, rqls_v1};
use smb_server::wire::header::Command;
use smb_server::wire::messages::{CreateContext, CreateResponse};
use smb_server::{ShareBackend, ntstatus};
use tempfile::tempdir;
use tokio::sync::Semaphore;

const FILE_DELETE_CHILD: u32 = 0x40;

#[tokio::test]
async fn exclusive_open_refuses_other_opens() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;

    let fa = a.open("f.txt", RW, 0).await.unwrap();
    for access in [FILE_READ_DATA, FILE_WRITE_DATA, DELETE] {
        assert_eq!(
            b.open("f.txt", access, SHARE_ALL).await,
            Err(ntstatus::STATUS_SHARING_VIOLATION),
            "access {access:#x}"
        );
    }
    // The same connection is refused as well.
    assert_eq!(
        a.open("f.txt", FILE_READ_DATA, SHARE_ALL).await,
        Err(ntstatus::STATUS_SHARING_VIOLATION)
    );
    // Attribute access does not take part.
    let attrs = b
        .open("f.txt", FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0)
        .await
        .unwrap();
    b.close(attrs).await;

    a.close(fa).await;
    let fb = b.open("f.txt", FILE_READ_DATA, SHARE_READ).await.unwrap();
    assert!(a.open("f.txt", FILE_READ_DATA, SHARE_ALL).await.is_ok());
    assert_eq!(
        a.open("f.txt", FILE_WRITE_DATA, SHARE_ALL).await,
        Err(ntstatus::STATUS_SHARING_VIOLATION)
    );
    // A new open must share what the existing opens hold.
    assert_eq!(
        a.open("f.txt", FILE_READ_DATA, SHARE_WRITE).await,
        Err(ntstatus::STATUS_SHARING_VIOLATION)
    );
    b.close(fb).await;
}

#[tokio::test]
async fn refused_overwrite_leaves_the_file_alone() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"precious").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;

    let fa = a.open("f.txt", FILE_READ_DATA, SHARE_READ).await.unwrap();
    for disposition in [FILE_OVERWRITE, FILE_OVERWRITE_IF] {
        let status = b
            .create(Create {
                name: "f.txt",
                disposition,
                ..Create::default()
            })
            .await
            .unwrap_err();
        assert_eq!(status, ntstatus::STATUS_SHARING_VIOLATION);
    }
    assert_eq!(std::fs::read(td.path().join("f.txt")).unwrap(), b"precious");
    a.close(fa).await;
}

#[cfg(unix)]
#[tokio::test]
async fn readonly_enforced_under_root_and_new_create() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"keep").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;

    for (disposition, access) in [
        (FILE_OPEN, FILE_WRITE_DATA),
        (FILE_OPEN_IF, FILE_APPEND_DATA),
        (FILE_OVERWRITE, FILE_READ_DATA),
        (FILE_OVERWRITE_IF, RW),
        (FILE_SUPERSEDE, FILE_READ_DATA),
    ] {
        let result = c
            .create(Create {
                name: "f.txt",
                disposition,
                access,
                ..Create::default()
            })
            .await;
        assert_eq!(
            result.map(|r| r.file_id),
            Err(ntstatus::STATUS_ACCESS_DENIED),
            "disposition {disposition}, access {access:#x}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    }

    let attrs = c
        .open("f.txt", FILE_WRITE_ATTRIBUTES, SHARE_ALL)
        .await
        .unwrap();
    let set_attrs = async |client: &mut Client, attributes: u32| {
        let mut data = vec![0; 40];
        data[32..36].copy_from_slice(&attributes.to_le_bytes());
        assert_eq!(
            client.set_info(attrs, FILE_BASIC_INFORMATION, data).await,
            0
        );
    };
    set_attrs(&mut c, FILE_ATTRIBUTE_NORMAL).await;
    let writer = c.open("f.txt", FILE_WRITE_DATA, SHARE_ALL).await.unwrap();
    c.close(writer).await;
    set_attrs(&mut c, FILE_ATTRIBUTE_READONLY).await;
    c.close(attrs).await;
    for disposition in [FILE_OPEN, FILE_OVERWRITE_IF] {
        let status = c
            .create(Create {
                name: "f.txt",
                access: RW | DELETE,
                disposition,
                options: FILE_DELETE_ON_CLOSE,
                ..Create::default()
            })
            .await
            .unwrap_err();
        assert_eq!(status, ntstatus::STATUS_CANNOT_DELETE);
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    }

    let new = c
        .create(Create {
            name: "new.txt",
            disposition: FILE_CREATE,
            attributes: FILE_ATTRIBUTE_READONLY,
            ..Create::default()
        })
        .await
        .unwrap();
    assert_eq!(c.write(new.file_id, 0, b"fresh").await, Ok(5));
    c.close(new.file_id).await;
    assert_eq!(
        c.open("new.txt", FILE_WRITE_DATA, SHARE_ALL).await,
        Err(ntstatus::STATUS_ACCESS_DENIED)
    );
    assert_eq!(std::fs::read(td.path().join("new.txt")).unwrap(), b"fresh");
}

#[cfg(unix)]
#[tokio::test]
async fn readonly_maximum_allowed_grants_only_available_rights() {
    use std::os::unix::fs::PermissionsExt;

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"keep").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let mut request = Create {
        name: "f.txt",
        access: MAXIMUM_ALLOWED,
        ..Create::default()
    };
    CreateContext::encode_chain(
        &[CreateContext {
            name: CreateContext::NAME_MXAC.to_vec(),
            data: Vec::new(),
        }],
        &mut request.contexts,
    )
    .unwrap();

    let expected = FILE_ALL_ACCESS & !(FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD);
    for disposition in [FILE_OPEN, FILE_OPEN_IF] {
        let opened = c
            .create(Create {
                disposition,
                ..request.clone()
            })
            .await
            .unwrap();
        let answers = CreateContext::parse_chain(&opened.create_contexts).unwrap();
        assert_eq!(answers[0].name, CreateContext::NAME_MXAC);
        assert_eq!(answers[0].data[4..], expected.to_le_bytes());
        let id = opened.file_id;
        assert_eq!(c.read(id, 0, 4).await.unwrap(), b"keep");
        assert_eq!(
            c.write(id, 0, b"lost").await,
            Err(ntstatus::STATUS_ACCESS_DENIED)
        );
        assert_eq!(
            c.query_file_info(id, FILE_ACCESS_INFORMATION)
                .await
                .unwrap(),
            expected.to_le_bytes()
        );
        c.close(id).await;
    }
    for access in [FILE_DELETE_CHILD, FILE_READ_DATA | FILE_DELETE_CHILD] {
        assert_eq!(
            c.open("f.txt", access, SHARE_ALL).await,
            Err(ntstatus::STATUS_ACCESS_DENIED)
        );
    }
    for access in [
        FILE_WRITE_DATA,
        FILE_APPEND_DATA,
        FILE_DELETE_CHILD,
        GENERIC_WRITE,
        GENERIC_ALL,
    ] {
        assert_eq!(
            c.open("f.txt", MAXIMUM_ALLOWED | access, SHARE_ALL).await,
            Err(ntstatus::STATUS_ACCESS_DENIED)
        );
    }
    for disposition in [FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE] {
        assert_eq!(
            c.create(Create {
                disposition,
                ..request.clone()
            })
            .await
            .unwrap_err(),
            ntstatus::STATUS_ACCESS_DENIED
        );
    }
    assert_eq!(std::fs::read(path).unwrap(), b"keep");

    let new = c
        .create(Create {
            name: "new.txt",
            disposition: FILE_OPEN_IF,
            ..request
        })
        .await
        .unwrap()
        .file_id;
    assert_eq!(c.write(new, 0, b"fresh").await, Ok(5));
    assert_eq!(
        c.query_file_info(new, FILE_ACCESS_INFORMATION)
            .await
            .unwrap(),
        FILE_ALL_ACCESS.to_le_bytes()
    );
    c.close(new).await;
}

#[tokio::test]
async fn readonly_during_a_lease_break_reduces_maximum_allowed() {
    for (disposition, access) in [
        (FILE_OPEN, MAXIMUM_ALLOWED),
        (FILE_OPEN_IF, MAXIMUM_ALLOWED),
        (FILE_OPEN, FILE_WRITE_DATA),
    ] {
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("f.txt"), b"keep").unwrap();
        let server = Server::public(local(td.path())).await;
        let mut a = server.client().await;
        let mut b = server.client().await;
        let reader = Create {
            access: FILE_READ_DATA | FILE_WRITE_ATTRIBUTES,
            ..leased("f.txt", rqls_v1([1; 16], RWH))
        };
        let held = a.create(reader.clone()).await.unwrap();
        assert_eq!(lease_reply(&held).unwrap().state, RWH);
        let request = Create {
            name: "f.txt",
            access,
            disposition,
            ..Create::default()
        };
        let mid = b.send_no_wait(Command::Create, &request.body()).await;
        let notice = a.next_break(Duration::from_secs(5)).await.unwrap();
        let mut basic = vec![0; 40];
        basic[32..36].copy_from_slice(&FILE_ATTRIBUTE_READONLY.to_le_bytes());
        assert_eq!(
            a.set_info(held.file_id, FILE_BASIC_INFORMATION, basic)
                .await,
            0
        );
        // The sharing check on resume must use the reduced grant.
        let second = if disposition == FILE_OPEN_IF {
            Some(
                a.create(Create {
                    share: SHARE_READ | SHARE_DELETE,
                    ..reader
                })
                .await
                .unwrap(),
            )
        } else {
            None
        };
        assert_eq!(a.ack(notice.lease_key, 0).await, 0);
        let (status, body) = b.recv(mid, Command::Create).await;
        a.close(held.file_id).await;
        if let Some(second) = second {
            a.close(second.file_id).await;
        }
        if access == FILE_WRITE_DATA {
            assert_eq!(status, ntstatus::STATUS_ACCESS_DENIED);
            continue;
        }
        assert_eq!(status, 0);
        let id = CreateResponse::parse(&body).unwrap().file_id;
        let expected = FILE_ALL_ACCESS & !(FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD);
        assert_eq!(
            b.query_file_info(id, FILE_ACCESS_INFORMATION)
                .await
                .unwrap(),
            expected.to_le_bytes()
        );
        assert_eq!(b.read(id, 0, 4).await.unwrap(), b"keep");
        assert_eq!(
            b.write(id, 0, b"lost").await,
            Err(ntstatus::STATUS_ACCESS_DENIED)
        );
        let other = a
            .open("f.txt", FILE_READ_DATA, SHARE_READ | SHARE_DELETE)
            .await
            .unwrap();
        a.close(other).await;
        b.close(id).await;
    }
}

#[tokio::test]
async fn overwrite_implied_access_only_at_admit() {
    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"original").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let mut c = server.client().await;

    let held = a
        .create(Create {
            share: SHARE_READ | SHARE_WRITE,
            ..leased("f.txt", rqls_v1([1; 16], RWH))
        })
        .await
        .unwrap();
    assert_eq!(lease_reply(&held).unwrap().state, RWH);
    let overwrite = Create {
        name: "f.txt",
        disposition: FILE_OVERWRITE,
        access: FILE_READ_ATTRIBUTES,
        ..Create::default()
    };
    let mid = b.send_no_wait(Command::Create, &overwrite.body()).await;
    let notice = a.next_break(Duration::from_secs(5)).await.unwrap();
    assert_eq!((notice.lease_key, notice.new_lease_state), ([1; 16], 0));
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    a.write(held.file_id, 0, b"written back").await.unwrap();
    assert_eq!(a.ack(notice.lease_key, 0).await, 0);
    let (status, body) = b.recv(mid, Command::Create).await;
    assert_eq!(status, 0);
    assert_eq!(std::fs::read(&path).unwrap(), b"");
    a.close(held.file_id).await;

    // B's attribute handle allows another client to cache writes.
    let cached = c
        .create(leased("f.txt", rqls_v1([2; 16], RWH)))
        .await
        .unwrap();
    assert_eq!(lease_reply(&cached).unwrap().state, RWH);
    c.close(cached.file_id).await;
    b.close(CreateResponse::parse(&body).unwrap().file_id).await;

    for (disposition, share) in [
        (FILE_OVERWRITE, SHARE_READ),
        (FILE_OVERWRITE_IF, SHARE_READ),
        (FILE_SUPERSEDE, SHARE_READ | SHARE_WRITE),
    ] {
        let request = Create {
            name: "f.txt",
            disposition,
            access: FILE_READ_DATA,
            share: SHARE_READ,
            ..Create::default()
        };
        let reader = a.open("f.txt", FILE_READ_DATA, share).await.unwrap();
        assert_eq!(
            b.create(request.clone()).await.unwrap_err(),
            ntstatus::STATUS_SHARING_VIOLATION,
            "disposition {disposition}"
        );
        a.close(reader).await;

        let opened = b.create(request).await.unwrap();
        let reader = c.open("f.txt", FILE_READ_DATA, SHARE_READ).await.unwrap();
        c.close(reader).await;
        b.close(opened.file_id).await;
    }
}

#[tokio::test]
async fn overwrite_rechecks_implied_access_after_a_lease_break() {
    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"original").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let reader = Create {
        access: FILE_READ_DATA,
        ..leased("f.txt", rqls_v1([1; 16], RWH))
    };
    let held = a.create(reader.clone()).await.unwrap();
    assert_eq!(lease_reply(&held).unwrap().state, RWH);
    let overwrite = Create {
        name: "f.txt",
        disposition: FILE_OVERWRITE,
        access: FILE_READ_DATA,
        ..Create::default()
    };
    let mid = b.send_no_wait(Command::Create, &overwrite.body()).await;
    let notice = a.next_break(Duration::from_secs(5)).await.unwrap();
    // A stops sharing writes on a second handle before acknowledging.
    let second = a
        .create(Create {
            share: SHARE_READ,
            ..reader
        })
        .await
        .unwrap();
    assert_eq!(a.ack(notice.lease_key, 0).await, 0);
    assert_eq!(
        b.recv(mid, Command::Create).await.0,
        ntstatus::STATUS_SHARING_VIOLATION
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    a.close(second.file_id).await;
    a.close(held.file_id).await;
}

#[tokio::test]
async fn overwrite_revalidates_after_wait() {
    enum Replacement {
        Missing,
        Exclusive,
        Writable,
        HardLink,
    }
    use Replacement::*;
    for replacement in [Missing, Exclusive, Writable, HardLink] {
        let td = tempdir().unwrap();
        let path = td.path().join("f.txt");
        std::fs::write(&path, b"original").unwrap();
        let server = Server::public(local(td.path())).await;
        let mut a = server.client().await;
        let mut b = server.client().await;
        let mut c = server.client().await;

        // A second handle on the lease keeps B waiting through the rename.
        let lease = || leased("f.txt", rqls_v1([1; 16], RWH));
        let held = a.create(lease()).await.unwrap();
        let mover = a
            .create(Create {
                access: RW | DELETE,
                ..lease()
            })
            .await
            .unwrap();
        assert_eq!(lease_reply(&mover).unwrap().state, RWH);
        let overwrite = Create {
            name: "f.txt",
            disposition: FILE_OVERWRITE,
            access: RW | DELETE,
            ..Create::default()
        };
        let mid = b.send_no_wait(Command::Create, &overwrite.body()).await;
        tokio::time::timeout(Duration::from_secs(5), b.recv_interim(mid))
            .await
            .expect("overwrite must wait for the lease break");
        a.close(held.file_id).await;
        assert_eq!(a.rename(mover.file_id, "old.txt", false).await, 0);
        if matches!(replacement, Writable) {
            assert_eq!(a.set_delete(mover.file_id, true).await, 0);
        }
        if matches!(replacement, HardLink) {
            std::fs::hard_link(td.path().join("old.txt"), &path).unwrap();
        } else if !matches!(replacement, Missing) {
            let new = a
                .create(Create {
                    name: "f.txt",
                    disposition: FILE_CREATE,
                    ..Create::default()
                })
                .await
                .unwrap();
            a.write(new.file_id, 0, b"replacement").await.unwrap();
            a.close(new.file_id).await;
            if matches!(replacement, Exclusive) {
                c.open("f.txt", RW, 0).await.unwrap();
            }
        }
        a.close(mover.file_id).await;

        let (status, body) = b.recv(mid, Command::Create).await;
        if matches!(replacement, HardLink) {
            assert_eq!(status, 0);
            let id = CreateResponse::parse(&body).unwrap().file_id;
            assert_eq!(b.rename(id, "done.txt", false).await, 0);
            b.close(id).await;
            assert!(!path.exists());
            assert!(td.path().join("old.txt").exists());
            assert_eq!(std::fs::read(td.path().join("done.txt")).unwrap(), b"");
            continue;
        }
        if matches!(replacement, Writable) {
            assert_eq!(status, 0);
            let id = CreateResponse::parse(&body).unwrap().file_id;
            assert_eq!(std::fs::read(&path).unwrap(), b"");
            assert_eq!(b.write(id, 0, b"new").await, Ok(3));
            b.close(id).await;
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            assert!(eventually(|| !td.path().join("old.txt").exists()).await);
            continue;
        }
        if matches!(replacement, Exclusive) {
            assert_eq!(status, ntstatus::STATUS_SHARING_VIOLATION);
            assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        } else {
            assert_eq!(status, ntstatus::STATUS_OBJECT_NAME_NOT_FOUND);
            assert!(!path.exists());
        }
        assert_eq!(
            std::fs::read(td.path().join("old.txt")).unwrap(),
            b"original"
        );
    }
}

#[tokio::test]
async fn failed_stat_after_wait_releases_the_overwrite() {
    use std::sync::atomic::Ordering;

    let td = tempdir().unwrap();
    let path = td.path().join("f.txt");
    std::fs::write(&path, b"original").unwrap();
    let (backend, counters) = Probe::new(td.path(), Counters::default());
    let server = Server::public(backend).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let held = a
        .create(leased("f.txt", rqls_v1([1; 16], RWH)))
        .await
        .unwrap();
    let overwrite = Create {
        name: "f.txt",
        disposition: FILE_OVERWRITE,
        ..Create::default()
    };
    let mid = b.send_no_wait(Command::Create, &overwrite.body()).await;
    tokio::time::timeout(Duration::from_secs(5), b.recv_interim(mid))
        .await
        .expect("overwrite must wait for the lease break");
    counters
        .fail_stats_after
        .store(Counters::get(&counters.stats), Ordering::SeqCst);
    a.close(held.file_id).await;
    assert_eq!(
        b.recv(mid, Command::Create).await.0,
        ntstatus::STATUS_NOT_SUPPORTED
    );
    assert_eq!(std::fs::read(path).unwrap(), b"original");
    assert_eq!(
        Counters::get(&counters.opens),
        Counters::get(&counters.closes)
    );
    counters.fail_stats_after.store(0, Ordering::SeqCst);
    let exclusive = a.open("f.txt", RW, 0).await.unwrap();
    a.close(exclusive).await;
}

#[tokio::test]
async fn delete_access_needs_share_delete() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut a = server.client().await;
    let mut b = server.client().await;

    let fa = a
        .open("f.txt", FILE_READ_DATA, SHARE_READ | SHARE_WRITE)
        .await
        .unwrap();
    assert_eq!(
        b.open("f.txt", DELETE, SHARE_ALL).await,
        Err(ntstatus::STATUS_SHARING_VIOLATION)
    );
    a.close(fa).await;
    let fb = b.open("f.txt", DELETE, SHARE_ALL).await.unwrap();
    // An open without FILE_SHARE_DELETE cannot join an open holding DELETE.
    assert_eq!(
        a.open("f.txt", FILE_READ_DATA, SHARE_READ | SHARE_WRITE)
            .await,
        Err(ntstatus::STATUS_SHARING_VIOLATION)
    );
    b.close(fb).await;
}

#[cfg(unix)]
#[tokio::test]
async fn a_symlink_open_through_a_parent_alias_follows_its_rename() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::create_dir_all(root.join("dir/target")).unwrap();
    std::os::unix::fs::symlink("dir", root.join("alias")).unwrap();
    std::os::unix::fs::symlink("target", root.join("dir/link")).unwrap();
    let server = Server::public(local(root)).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let link = a
        .open_with_options("dir\\link", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    let alias = b
        .open_with_options("alias\\link", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    assert_eq!(a.rename(link, "dir\\moved_link", false).await, 0);
    assert_eq!(b.set_delete(alias, true).await, 0);
    b.close(alias).await;
    assert!(root.join("dir/moved_link").is_symlink());
    a.close(link).await;
    assert!(!root.join("dir/moved_link").is_symlink());
    assert!(root.join("dir/target").is_dir());
}

#[cfg(unix)]
#[tokio::test]
async fn failed_stream_open_removes_only_the_verified_base() {
    for replace in [false, true] {
        let td = tempdir().unwrap();
        let (backend, counters) = Probe::new(
            td.path(),
            Counters {
                unlink_gate: Some(Semaphore::new(0)),
                ..Counters::default()
            },
        );
        if !backend.capabilities().named_streams {
            return;
        }
        // Probe opens the base on disk and refuses the named stream.
        let server = Server::public(backend).await;
        let mut maker = server.client().await;
        let create = Create {
            name: "new:s",
            disposition: FILE_CREATE,
            ..Create::default()
        };
        let path = td.path().join("new");
        tokio::time::timeout(Duration::from_secs(5), async {
            let mid = maker.send_no_wait(Command::Create, &create.body()).await;
            counters.unlink_started.notified().await;
            assert!(path.exists());
            assert_eq!(Counters::get(&counters.stats), 1);
            if replace {
                let replacement = td.path().join("replacement");
                std::fs::write(&replacement, b"host data").unwrap();
                std::fs::rename(replacement, &path).unwrap();
            }
            counters.unlink_gate.as_ref().unwrap().add_permits(1);
            assert_eq!(
                maker.recv(mid, Command::Create).await.0,
                ntstatus::STATUS_ACCESS_DENIED
            );
        })
        .await
        .expect("rollback must finish");
        if replace {
            assert_eq!(std::fs::read(path).unwrap(), b"host data");
        } else {
            assert!(!path.exists());
        }
    }
}

fn create_with_eas() -> Create<'static> {
    let mut create = Create {
        name: "new",
        disposition: FILE_CREATE,
        ..Create::default()
    };
    CreateContext::encode_chain(
        &[CreateContext {
            name: CreateContext::NAME_EXTA.to_vec(),
            data: b"\0\0\0\0\0\x01\x01\0n\0v".to_vec(),
        }],
        &mut create.contexts,
    )
    .unwrap();
    create
}

#[tokio::test]
async fn failed_eas_remove_only_an_unclaimed_creation() {
    for writer in [false, true] {
        let td = tempdir().unwrap();
        let (backend, counters) = Probe::new(
            td.path(),
            Counters {
                fail_eas_gate: Some(Semaphore::new(0)),
                ..Counters::default()
            },
        );
        let server = Server::public(backend).await;
        let mut maker = server.client().await;
        let mut other = server.client().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            let mid = maker
                .send_no_wait(Command::Create, &create_with_eas().body())
                .await;
            counters.ea_started.notified().await;
            if writer {
                let id = other.open("new", RW, SHARE_ALL).await.unwrap();
                assert_eq!(other.write(id, 0, b"saved").await, Ok(5));
                assert_eq!(other.flush(id).await, 0);
                other.close(id).await;
            }
            counters.fail_eas_gate.as_ref().unwrap().add_permits(1);
            assert_eq!(
                maker.recv(mid, Command::Create).await.0,
                ntstatus::STATUS_ACCESS_DENIED
            );
        })
        .await
        .expect("EA failure must finish");
        let path = td.path().join("new");
        if writer {
            assert_eq!(std::fs::read(path).unwrap(), b"saved");
        } else {
            assert!(!path.exists());
        }
    }
}

#[tokio::test]
async fn cancelling_a_creator_preserves_the_lease_holders_writes() {
    claimed_create(true, "new").await;
    #[cfg(unix)]
    claimed_create(true, "alias").await;
}

#[tokio::test]
async fn failed_creator_stat_preserves_writes_after_the_writer_closes() {
    claimed_create(false, "new").await;
    #[cfg(unix)]
    claimed_create(false, "alias").await;
}

async fn claimed_create(cancel: bool, name: &str) {
    use std::sync::atomic::Ordering;

    let td = tempdir().unwrap();
    #[cfg(unix)]
    if name != "new" {
        std::os::unix::fs::symlink("new", td.path().join(name)).unwrap();
    }
    let (backend, counters) = Probe::new(
        td.path(),
        Counters {
            created_gate: Some(Semaphore::new(0)),
            fail_eas_gate: cancel.then(|| Semaphore::new(1)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut maker = server.client().await;
    let mut holder = server.client().await;
    let create = if cancel {
        create_with_eas()
    } else {
        Create {
            name: "new",
            disposition: FILE_CREATE,
            ..Create::default()
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let mid = maker.send_no_wait(Command::Create, &create.body()).await;
        assert!(eventually(|| Counters::get(&counters.opens) == 1).await);
        let held = holder
            .create(leased(name, rqls_v1([1; 16], RWH)))
            .await
            .unwrap();
        assert_eq!(lease_reply(&held).unwrap().state, RWH);
        assert_eq!(holder.write(held.file_id, 0, b"saved").await, Ok(5));
        assert_eq!(holder.flush(held.file_id).await, 0);
        let gate = counters.created_gate.as_ref().unwrap();
        if cancel {
            gate.add_permits(1);
            let id = maker.recv_interim(mid).await;
            maker.cancel(mid, Some(id)).await;
            assert_eq!(
                maker.recv(mid, Command::Create).await.0,
                ntstatus::STATUS_CANCELLED
            );
            holder.close(held.file_id).await;
        } else {
            holder.close(held.file_id).await;
            // Only the creator's first stat fails. A retry would identify the claimed file.
            counters.fail_next_stat.store(true, Ordering::SeqCst);
            gate.add_permits(1);
            assert_eq!(
                maker.recv(mid, Command::Create).await.0,
                ntstatus::STATUS_NOT_SUPPORTED
            );
        }
        let reopened = holder.open("new", RW, SHARE_ALL).await.unwrap();
        assert_eq!(holder.read(reopened, 0, 5).await.unwrap(), b"saved");
        holder.close(reopened).await;
    })
    .await
    .expect("creator and writer must finish");
}

#[tokio::test]
async fn ea_release_no_deadlock() {
    let td = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"data").unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            created_gate: Some(Semaphore::new(0)),
            close_gate: Some(Semaphore::new(1)),
            ..Counters::default()
        },
    );
    if !backend.capabilities().extended_attributes {
        eprintln!("skipping: no extended attributes on {}", root.display());
        return;
    }
    let server = Server::public(backend).await;
    let mut maker = server.client().await;
    let mut holder = server.client().await;
    let mut mover = server.client().await;
    let source = mover.open("source", DELETE, SHARE_ALL).await.unwrap();
    let create = create_with_eas();

    tokio::time::timeout(Duration::from_secs(5), async {
        // Take a write lease between creation on disk and registration in the file table.
        let mid = maker.send_no_wait(Command::Create, &create.body()).await;
        assert!(eventually(|| Counters::get(&counters.opens) == 2).await);
        let held = holder
            .create(Create {
                access: RW | DELETE,
                options: FILE_DELETE_ON_CLOSE,
                ..leased("new", rqls_v1([1; 16], RWH))
            })
            .await
            .unwrap();
        assert_eq!(lease_reply(&held).unwrap().state, RWH);
        let created = counters.created_gate.as_ref().unwrap();
        created.add_permits(1);
        maker.recv_interim(mid).await;

        // Closing the lease holder marks the file for deletion. The waiting
        // CREATE fails its sharing check and closes the last handle.
        holder.close(held.file_id).await;
        assert!(eventually(|| Counters::get(&counters.closes) == 2).await);

        // Keep a reader on the names lock until the rename queues for it.
        let sibling = Create {
            name: "sibling",
            disposition: FILE_CREATE,
            ..Create::default()
        };
        let other = holder.send_no_wait(Command::Create, &sibling.body()).await;
        assert!(eventually(|| Counters::get(&counters.opens) == 4).await);
        let checks = Counters::get(&counters.capability_checks);
        let (status, ()) = tokio::join!(mover.rename(source, "moved", false), async {
            assert!(eventually(|| Counters::get(&counters.capability_checks) > checks).await);
            counters.close_gate.as_ref().unwrap().add_permits(3);
            created.add_permits(1);
        });
        assert_eq!(status, 0);
        assert_eq!(
            maker.recv(mid, Command::Create).await.0,
            ntstatus::STATUS_DELETE_PENDING
        );
        let (status, body) = holder.recv(other, Command::Create).await;
        assert_eq!(status, 0);
        holder
            .close(CreateResponse::parse(&body).unwrap().file_id)
            .await;
        mover.close(source).await;
    })
    .await
    .expect("EA cleanup and the queued rename must finish");
    assert!(!root.join("new").exists());
    assert_eq!(std::fs::read(root.join("moved")).unwrap(), b"data");
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq)]
enum Target {
    Open,
    Pending,
    Closing,
}

#[cfg(unix)]
async fn rename_between_link_and_file(from: &str, to: &str, state: Target) {
    let pending = state != Target::Open;
    let closing = state == Target::Closing;
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("file"), b"data").unwrap();
    std::os::unix::fs::symlink("file", root.join("link")).unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            unlink_gate: closing.then(|| Semaphore::new(0)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let source = a.open(from, RW | DELETE, SHARE_ALL).await.unwrap();
    let target = b.open(to, RW | DELETE, SHARE_ALL).await.unwrap();
    if pending {
        assert_eq!(b.set_delete(target, true).await, 0);
    }
    let check = async {
        if closing {
            counters.unlink_started.notified().await;
        }
        let expected = if pending {
            ntstatus::STATUS_DELETE_PENDING
        } else {
            ntstatus::STATUS_ACCESS_DENIED
        };
        assert_eq!(a.rename(source, to, true).await, expected, "{from} to {to}");
        assert_eq!(std::fs::read(root.join("file")).unwrap(), b"data");
        assert!(root.join("link").is_symlink());
        assert_eq!(Counters::get(&counters.renames), 0);
        if let Some(gate) = &counters.unlink_gate {
            gate.add_permits(1);
        }
    };
    if closing {
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(check, b.close(target));
        })
        .await
        .expect("rename must answer before the target unlink finishes");
    } else {
        check.await;
        if pending {
            assert_eq!(b.set_delete(target, false).await, 0);
        }
        b.close(target).await;
    }
    assert_eq!(a.read(source, 0, 4).await.unwrap(), b"data");
    a.close(source).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rename_link_over_open_file() {
    rename_between_link_and_file("link", "file", Target::Open).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rename_link_over_pending_file() {
    rename_between_link_and_file("link", "file", Target::Pending).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rename_link_over_closing_file() {
    rename_between_link_and_file("link", "file", Target::Closing).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rename_file_over_open_link() {
    rename_between_link_and_file("file", "link", Target::Open).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rename_file_over_pending_link() {
    rename_between_link_and_file("file", "link", Target::Pending).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rename_file_over_closing_link() {
    rename_between_link_and_file("file", "link", Target::Closing).await;
}

#[cfg(unix)]
#[tokio::test]
async fn renaming_a_hard_link_to_itself_through_a_parent_alias_keeps_both_names() {
    use common::notify::{NAMES, added, arm, wait_notify};

    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::create_dir(root.join("dir")).unwrap();
    std::fs::write(root.join("dir/f"), b"data").unwrap();
    std::fs::hard_link(root.join("dir/f"), root.join("dir/g")).unwrap();
    std::os::unix::fs::symlink("dir", root.join("alias")).unwrap();
    let server = Server::public(local(root)).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let source = a.open("alias\\f", RW | DELETE, SHARE_ALL).await.unwrap();
    let sibling = b.open("dir\\g", RW, SHARE_ALL).await.unwrap();
    let dir = b.open_dir("dir").await;
    let mid = arm(&mut b, dir, 4096, NAMES, false).await;
    assert_eq!(a.rename(source, "dir\\f", true).await, 0);
    for path in ["dir/f", "dir/g"] {
        assert_eq!(std::fs::read(root.join(path)).unwrap(), b"data");
    }
    assert_eq!(a.read(source, 0, 4).await.unwrap(), b"data");
    assert_eq!(b.read(sibling, 0, 4).await.unwrap(), b"data");
    let marker = a
        .create(Create {
            name: "dir\\marker",
            disposition: FILE_CREATE,
            ..Create::default()
        })
        .await
        .unwrap();
    assert_eq!(
        wait_notify(&mut b, mid, 4096).await,
        (0, vec![added("marker")])
    );
    a.close(marker.file_id).await;
    a.close(source).await;
    b.close(sibling).await;
    b.close(dir).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn failed_eas_through_a_dangling_symlink_remove_only_the_new_referent() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::os::unix::fs::symlink("target", root.join("link")).unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            fail_eas_gate: Some(Semaphore::new(1)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut client = server.client().await;
    let status = client
        .create(Create {
            name: "link",
            disposition: FILE_OPEN_IF,
            ..create_with_eas()
        })
        .await
        .unwrap_err();
    assert_eq!(status, ntstatus::STATUS_ACCESS_DENIED);
    assert_eq!(Counters::get(&counters.opens), 1);
    assert_eq!(
        std::fs::read_link(root.join("link")).unwrap(),
        std::path::Path::new("target")
    );
    assert!(!root.join("target").exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rollback_reserves_the_link_and_referent_until_unlink_finishes() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::os::unix::fs::symlink("target", root.join("link")).unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            fail_eas_gate: Some(Semaphore::new(1)),
            unlink_gate: Some(Semaphore::new(0)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut maker = server.client().await;
    let mut other = server.client().await;
    let create = Create {
        name: "link",
        disposition: FILE_OPEN_IF,
        ..create_with_eas()
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let mid = maker.send_no_wait(Command::Create, &create.body()).await;
        counters.unlink_started.notified().await;
        for name in ["target", "link"] {
            assert_eq!(
                other.open(name, RW, SHARE_ALL).await,
                Err(ntstatus::STATUS_DELETE_PENDING),
                "{name}"
            );
        }
        std::fs::write(root.join("replacement"), b"host data").unwrap();
        std::fs::rename(root.join("replacement"), root.join("target")).unwrap();
        counters.unlink_gate.as_ref().unwrap().add_permits(1);
        assert_eq!(
            maker.recv(mid, Command::Create).await.0,
            ntstatus::STATUS_ACCESS_DENIED
        );
        let id = other.open("link", RW, SHARE_ALL).await.unwrap();
        assert_eq!(other.read(id, 0, 9).await.unwrap(), b"host data");
        other.close(id).await;
    })
    .await
    .expect("rollback and retry must finish");
}

#[cfg(unix)]
mod replacement_symlink {
    use super::*;
    use smb_server::{
        BackendCapabilities, Handle, LocalFsBackend, OpenAction, OpenOptions, PathResolution,
        SmbPath, SmbResult,
    };
    use std::fs;
    use std::path::Path;

    struct DefaultUnlink(LocalFsBackend);

    #[async_trait::async_trait]
    impl ShareBackend for DefaultUnlink {
        async fn open(
            &self,
            path: &SmbPath,
            opts: OpenOptions,
        ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
            self.open_with_mode(path, opts, false).await
        }

        #[doc(hidden)]
        async fn open_with_mode(
            &self,
            path: &SmbPath,
            opts: OpenOptions,
            metadata_only: bool,
        ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
            self.0.open_with_mode(path, opts, metadata_only).await
        }

        async fn resolve_path(&self, path: &SmbPath) -> SmbResult<PathResolution> {
            self.0.resolve_path(path).await
        }

        async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
            self.0.unlink(path).await
        }

        async fn unlink_open(&self, path: &SmbPath, index: u64) -> SmbResult<()> {
            self.0.unlink_open(path, index).await
        }

        async fn rename(&self, from: &SmbPath, to: &SmbPath, replace: bool) -> SmbResult<()> {
            self.0.rename(from, to, replace).await
        }

        #[doc(hidden)]
        async fn rename_open_entry(
            &self,
            from: &SmbPath,
            to: &SmbPath,
            replace: bool,
            expected_source_index: u64,
        ) -> SmbResult<smb_server::RenameOutcome> {
            self.0
                .rename_open_entry(from, to, replace, expected_source_index)
                .await
        }

        fn capabilities(&self) -> BackendCapabilities {
            self.0.capabilities()
        }
    }

    async fn check(root: &Path, backend: impl ShareBackend) {
        let server = Server::public(backend).await;
        let mut c = server.client().await;
        let id = c
            .create(Create {
                name: "f",
                disposition: FILE_CREATE,
                ..Create::default()
            })
            .await
            .unwrap()
            .file_id;
        c.write(id, 0, b"data").await.unwrap();
        c.close(id).await;
        let path = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.is_file() && p.file_name().unwrap() != ".smb-encryption")
            .unwrap();
        let data = fs::read(&path).unwrap();
        let saved = root.join("saved");
        let id = c
            .open_with_options("f", RW | DELETE, FILE_DELETE_ON_CLOSE)
            .await
            .unwrap();
        fs::rename(&path, &saved).unwrap();
        std::os::unix::fs::symlink("saved", &path).unwrap();
        c.close(id).await;
        assert_eq!(fs::read(saved).unwrap(), data);
        assert_eq!(fs::read_link(path).unwrap(), Path::new("saved"));
    }

    #[tokio::test]
    async fn local_delete_on_close() {
        let td = tempdir().unwrap();
        check(td.path(), local(td.path())).await;
    }

    #[tokio::test]
    async fn probe_delete_on_close() {
        let td = tempdir().unwrap();
        check(td.path(), Probe::new(td.path(), Counters::default()).0).await;
    }

    #[tokio::test]
    async fn default_delete_on_close() {
        let td = tempdir().unwrap();
        check(td.path(), DefaultUnlink(local(td.path()))).await;
    }

    #[cfg(feature = "encryption")]
    #[tokio::test]
    async fn encrypted_delete_on_close() {
        for encrypt_names in [false, true] {
            let td = tempdir().unwrap();
            let backend = smb_server::EncryptedBackend::builder(local(td.path()), [0x5a; 32])
                .encrypt_names(encrypt_names)
                .build()
                .await
                .unwrap();
            check(td.path(), backend).await;
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn disposition_after_symlink_rename_removes_the_surviving_link() {
    use std::os::unix::fs::symlink;

    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("file"), b"data").unwrap();
    std::fs::write(root.join("other"), b"other").unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    for target in ["file", "src", "other"] {
        symlink("file", root.join("src")).unwrap();
        symlink(target, root.join("dst")).unwrap();
        let id = c.open("src", RW | DELETE, SHARE_ALL).await.unwrap();
        assert_eq!(c.rename(id, "dst", true).await, 0);
        assert!(!root.join("src").is_symlink());
        assert_eq!(std::fs::read(root.join("dst")).unwrap(), b"data");
        assert_eq!(c.set_delete(id, true).await, 0);
        c.close(id).await;
        assert!(!root.join("dst").is_symlink(), "{target}");
        assert_eq!(std::fs::read(root.join("file")).unwrap(), b"data");
        assert_eq!(std::fs::read(root.join("other")).unwrap(), b"other");
    }
}

#[tokio::test]
async fn denied_delete_on_close_never_creates_or_announces_a_file() {
    use common::notify::{NAMES, added, arm, wait_notify};
    use std::sync::atomic::Ordering;

    let td = tempdir().unwrap();
    let (backend, counters) = Probe::new(td.path(), Counters::default());
    let server = Server::public(backend).await;
    let mut c = server.client().await;
    let mut watcher = server.client().await;
    let dir = watcher.open_dir("").await;
    let mid = arm(&mut watcher, dir, 4096, NAMES, false).await;
    counters.deny_delete.store(true, Ordering::SeqCst);
    let request = |name, disposition| Create {
        name,
        access: RW | DELETE,
        disposition,
        options: FILE_DELETE_ON_CLOSE,
        ..Create::default()
    };
    let opens = Counters::get(&counters.opens);
    for disposition in [FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE_IF, FILE_SUPERSEDE] {
        assert_eq!(
            c.create(request("denied", disposition)).await.unwrap_err(),
            ntstatus::STATUS_ACCESS_DENIED
        );
        assert!(!td.path().join("denied").exists());
    }
    counters.deny_delete.store(false, Ordering::SeqCst);
    let id = c
        .create(request("allowed", FILE_CREATE))
        .await
        .unwrap()
        .file_id;
    assert_eq!(
        wait_notify(&mut watcher, mid, 4096).await,
        (0, vec![added("allowed")])
    );
    assert_eq!(Counters::get(&counters.opens), opens + 1);
    assert!(td.path().join("allowed").is_file());
    c.close(id).await;
    assert!(!td.path().join("allowed").exists());
    watcher.close(dir).await;
}

#[tokio::test]
async fn missing_delete_precheck_still_marks_the_open_pending() {
    let td = tempdir().unwrap();
    let path = td.path().join("f");
    std::fs::write(&path, b"data").unwrap();
    let (backend, counters) = Probe::new(td.path(), Counters::default());
    let server = Server::public(backend).await;
    let mut c = server.client().await;
    let id = c.open("f", RW | DELETE, SHARE_ALL).await.unwrap();
    counters
        .missing_delete
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(c.set_delete(id, true).await, 0);
    let info = c
        .query_file_info(id, FILE_STANDARD_INFORMATION)
        .await
        .unwrap();
    assert_eq!(info[20], 1);
    c.close(id).await;
    assert!(!path.exists());
}

#[tokio::test]
async fn empty_extended_disposition_checks_delete_access_then_length() {
    const DISPOSITION_EX: u8 = 0x40;
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f"), b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    for (access, status) in [
        (RW | DELETE, ntstatus::STATUS_INFO_LENGTH_MISMATCH),
        (RW, ntstatus::STATUS_ACCESS_DENIED),
    ] {
        let id = c.open("f", access, SHARE_ALL).await.unwrap();
        assert_eq!(c.set_info(id, DISPOSITION_EX, vec![]).await, status);
        c.close(id).await;
    }
}

#[tokio::test]
async fn disposition_rechecks_the_new_path_after_a_concurrent_rename() {
    use std::sync::atomic::Ordering;

    let td = tempdir().unwrap();
    std::fs::write(td.path().join("old"), b"data").unwrap();
    let (backend, counters) = Probe::new(
        td.path(),
        Counters {
            delete_gate: Some(Semaphore::new(0)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let first = a.open("old", RW | DELETE, SHARE_ALL).await.unwrap();
    let second = b.open("old", RW | DELETE, SHARE_ALL).await.unwrap();
    counters.missing_delete.store(true, Ordering::SeqCst);
    let (status, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(a.set_delete(first, true), async {
            counters.delete_started.notified().await;
            assert_eq!(b.rename(second, "new", false).await, 0);
            counters.deny_delete.store(true, Ordering::SeqCst);
            counters.delete_gate.as_ref().unwrap().add_permits(1);
        })
    })
    .await
    .unwrap();
    assert_eq!(status, ntstatus::STATUS_ACCESS_DENIED);
    a.close(first).await;
    b.close(second).await;
    assert_eq!(std::fs::read(td.path().join("new")).unwrap(), b"data");
}

#[tokio::test]
async fn an_existing_entry_keeps_collision_and_read_only_status_before_delete_denial() {
    let td = tempdir().unwrap();
    let path = td.path().join("existing");
    std::fs::write(&path, b"keep").unwrap();
    let (backend, counters) = Probe::new(td.path(), Counters::default());
    counters
        .deny_delete
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let server = Server::public(backend).await;
    let mut c = server.client().await;
    let request = |disposition| Create {
        name: "existing",
        access: RW | DELETE,
        disposition,
        options: FILE_DELETE_ON_CLOSE,
        ..Create::default()
    };
    assert_eq!(
        c.create(request(FILE_CREATE)).await.unwrap_err(),
        ntstatus::STATUS_OBJECT_NAME_COLLISION
    );
    let original = path.metadata().unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&path, readonly).unwrap();
    for disposition in [FILE_OPEN_IF, FILE_OVERWRITE_IF, FILE_SUPERSEDE] {
        assert_eq!(
            c.create(request(disposition)).await.unwrap_err(),
            ntstatus::STATUS_CANNOT_DELETE
        );
    }
    std::fs::set_permissions(&path, original).unwrap();
    assert_eq!(std::fs::read(path).unwrap(), b"keep");
}

#[cfg(unix)]
async fn rename_replacement(original_is_link: bool) {
    use std::fs;
    use std::os::unix::fs::symlink;

    let td = tempdir().unwrap();
    let path = td.path().join("f");
    let saved = td.path().join("saved");
    let moved = td.path().join("g");
    if original_is_link {
        fs::write(&saved, b"data").unwrap();
        symlink("saved", &path).unwrap();
    } else {
        fs::write(&path, b"data").unwrap();
    }
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let old = c
        .open_with_options("f", RW | DELETE, FILE_DELETE_ON_CLOSE)
        .await
        .unwrap();
    if original_is_link {
        fs::rename(&saved, &path).unwrap();
    } else {
        fs::rename(&path, &saved).unwrap();
        symlink("saved", &path).unwrap();
    }
    let new = c.open("f", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(c.rename(new, "g", false).await, 0);
    c.close(new).await;
    c.close(old).await;
    assert_eq!(fs::read(&moved).unwrap(), b"data");
    assert_eq!(moved.is_symlink(), !original_is_link);
    if !original_is_link {
        assert_eq!(fs::read(saved).unwrap(), b"data");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn rename_replacement_preserves_regular_file_on_symlink_close() {
    rename_replacement(true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn rename_replacement_preserves_symlink_on_regular_file_close() {
    rename_replacement(false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn disposition_after_symlink_rename_removes_the_surviving_file() {
    let td = tempdir().unwrap();
    let file = td.path().join("file");
    std::fs::write(&file, b"data").unwrap();
    std::os::unix::fs::symlink("file", td.path().join("src")).unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let id = c.open("src", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(c.rename(id, "file", true).await, 0);
    assert_eq!(std::fs::read(&file).unwrap(), b"data");
    assert_eq!(c.set_delete(id, true).await, 0);
    c.close(id).await;
    assert_eq!(
        file.symlink_metadata().unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[cfg(unix)]
async fn rename_with_lookup_fault(
    root: &std::path::Path,
    to: &str,
    after_probe: impl FnOnce(),
) -> (Server, Client, smb_server::wire::messages::FileId, bool) {
    use std::sync::atomic::Ordering;

    let (backend, counters) = Probe::new(
        root,
        Counters {
            rename_gate: Some(Semaphore::new(0)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut c = server.client().await;
    let id = c.open("src", RW | DELETE, SHARE_ALL).await.unwrap();
    let (status, ()) = tokio::join!(c.rename(id, to, true), async {
        assert!(eventually(|| Counters::get(&counters.renames) == 1).await);
        after_probe();
        counters.fail_resolution.store(true, Ordering::SeqCst);
        counters.rename_gate.as_ref().unwrap().add_permits(2);
    });
    assert_eq!(status, 0);
    let looked_up = !counters.fail_resolution.swap(false, Ordering::SeqCst);
    (server, c, id, looked_up)
}

#[cfg(unix)]
#[tokio::test]
async fn disposition_after_rename_needs_no_destination_lookup() {
    use std::fs;
    use std::os::unix::fs::symlink;

    for (to, replace) in [
        ("dst", false),
        ("dst", true),
        ("file", false),
        ("file", true),
    ] {
        let td = tempdir().unwrap();
        let root = td.path();
        let dst = root.join(to);
        fs::write(root.join("file"), b"data").unwrap();
        symlink("file", root.join("src")).unwrap();
        if to == "dst" {
            symlink("file", &dst).unwrap();
        }
        fs::hard_link(root.join("file"), root.join("original")).unwrap();
        symlink("original", root.join("replacement")).unwrap();
        let (_server, mut c, id, looked_up) = rename_with_lookup_fault(root, to, || {}).await;
        assert!(!looked_up);
        assert!(!root.join("src").is_symlink());
        assert_eq!(dst.is_symlink(), to == "dst");
        if replace {
            fs::rename(root.join("replacement"), &dst).unwrap();
        }
        assert_eq!(c.set_delete(id, true).await, 0);
        c.close(id).await;
        assert_eq!(dst.symlink_metadata().is_ok(), replace);
        if to == "dst" {
            assert_eq!(fs::read(root.join("file")).unwrap(), b"data");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn disposition_preserves_a_restored_destination() {
    use std::fs;

    let td = tempdir().unwrap();
    let root = td.path();
    fs::write(root.join("a"), b"source").unwrap();
    std::os::unix::fs::symlink("a", root.join("src")).unwrap();
    let dst = root.join("dst");
    let saved = root.join("saved");
    fs::write(&dst, b"unrelated").unwrap();
    let (_server, mut c, id, _) = rename_with_lookup_fault(root, "dst", || {
        fs::rename(&dst, &saved).unwrap();
    })
    .await;
    assert!(dst.is_symlink());
    fs::rename(saved, &dst).unwrap();
    assert_eq!(c.set_delete(id, true).await, 0);
    c.close(id).await;
    assert_eq!(fs::read(dst).unwrap(), b"unrelated");
    assert_eq!(fs::read(root.join("a")).unwrap(), b"source");
}

#[cfg(unix)]
async fn delete_after_second_rename(to: &str) {
    use std::fs;
    use std::os::unix::fs::symlink;

    let td = tempdir().unwrap();
    let root = td.path();
    fs::write(root.join("file"), b"data").unwrap();
    symlink("file", root.join("src")).unwrap();
    if to == "dst" {
        symlink("file", root.join("dst")).unwrap();
    }
    let (_server, mut c, id, _) = rename_with_lookup_fault(root, to, || {}).await;
    assert_eq!(c.rename(id, "final_name", false).await, 0);
    let moved = root.join("final_name");
    assert_eq!(fs::read(&moved).unwrap(), b"data");
    assert_eq!(c.set_delete(id, true).await, 0);
    c.close(id).await;
    assert_eq!(
        moved.symlink_metadata().unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    if to == "dst" {
        assert_eq!(fs::read(root.join("file")).unwrap(), b"data");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn disposition_after_second_rename_of_file() {
    delete_after_second_rename("file").await;
}

#[cfg(unix)]
#[tokio::test]
async fn disposition_after_second_rename_of_link() {
    delete_after_second_rename("dst").await;
}

#[cfg(unix)]
mod symlink_disposition {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    fn replace_target(root: &Path) {
        fs::rename(root.join("target"), root.join("target_old")).unwrap();
        fs::write(root.join("target"), b"new").unwrap();
    }

    #[cfg(target_os = "linux")]
    fn hard_linked_symlinks(root: &Path) {
        fs::write(root.join("target"), b"data").unwrap();
        symlink("target", root.join("link_a")).unwrap();
        fs::hard_link(root.join("link_a"), root.join("link_b")).unwrap();
        assert!(root.join("link_b").is_symlink());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hard_linked_symlinks_unlink_on_their_own_last_close() {
        for (first, last) in [("link_a", "link_b"), ("link_b", "link_a")] {
            let td = tempdir().unwrap();
            let root = td.path();
            hard_linked_symlinks(root);
            let server = Server::public(local(root)).await;
            let mut c = server.client().await;
            let a = c.open("link_a", RW | DELETE, SHARE_ALL).await.unwrap();
            let b = c.open("link_b", RW | DELETE, SHARE_ALL).await.unwrap();
            assert_eq!(c.set_delete(a, true).await, 0);
            assert_eq!(c.set_delete(b, true).await, 0);
            let (first_id, last_id) = if first == "link_a" { (a, b) } else { (b, a) };
            c.close(first_id).await;
            assert!(!root.join(first).is_symlink(), "{first}");
            assert!(root.join(last).is_symlink(), "{last}");
            c.close(last_id).await;
            assert!(!root.join(last).is_symlink(), "{last}");
            assert_eq!(fs::read(root.join("target")).unwrap(), b"data");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hard_linked_symlinks_merge_opens_on_replacement() {
        let td = tempdir().unwrap();
        let root = td.path();
        hard_linked_symlinks(root);
        let server = Server::public(local(root)).await;
        let mut c = server.client().await;
        let a = c.open("link_a", RW | DELETE, SHARE_ALL).await.unwrap();
        let b = c.open("link_b", RW | DELETE, SHARE_ALL).await.unwrap();
        assert_eq!(c.rename(a, "moved", false).await, 0);
        assert!(!root.join("link_a").is_symlink());
        assert!(root.join("moved").is_symlink());
        assert_eq!(c.rename(a, "link_b", true).await, 0);
        assert!(!root.join("moved").is_symlink());
        assert_eq!(c.set_delete(a, true).await, 0);
        c.close(a).await;
        assert!(root.join("link_b").is_symlink());
        c.close(b).await;
        assert!(!root.join("link_b").is_symlink());
        assert_eq!(fs::read(root.join("target")).unwrap(), b"data");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hard_linked_symlinks_distinguish_parents_and_resolve_aliases() {
        let td = tempdir().unwrap();
        let root = td.path();
        for dir in ["one", "two"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        fs::write(root.join("target"), b"data").unwrap();
        symlink("../target", root.join("one/link")).unwrap();
        fs::hard_link(root.join("one/link"), root.join("two/link")).unwrap();
        symlink("one", root.join("alias")).unwrap();
        let server = Server::public(local(root)).await;
        let mut c = server.client().await;
        let first = c.open("one\\link", RW | DELETE, SHARE_ALL).await.unwrap();
        let alias = c.open("alias\\link", RW | DELETE, SHARE_ALL).await.unwrap();
        assert_eq!(c.set_delete(first, true).await, 0);
        let sibling = c.open("two\\link", RW | DELETE, SHARE_ALL).await.unwrap();
        c.close(first).await;
        assert!(root.join("one/link").is_symlink());
        c.close(alias).await;
        assert!(!root.join("one/link").is_symlink());
        c.close(sibling).await;
        assert!(root.join("two/link").is_symlink());
        assert_eq!(fs::read(root.join("target")).unwrap(), b"data");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hard_linked_symlinks_clear_only_the_selected_disposition() {
        let td = tempdir().unwrap();
        let root = td.path();
        hard_linked_symlinks(root);
        let server = Server::public(local(root)).await;
        let mut c = server.client().await;
        let a = c.open("link_a", RW | DELETE, SHARE_ALL).await.unwrap();
        let b = c.open("link_b", RW | DELETE, SHARE_ALL).await.unwrap();
        assert_eq!(c.set_delete(a, true).await, 0);
        assert_eq!(c.set_delete(b, true).await, 0);
        assert_eq!(c.set_delete(b, false).await, 0);
        c.close(b).await;
        c.close(a).await;
        assert!(!root.join("link_a").is_symlink());
        assert!(root.join("link_b").is_symlink());
        assert_eq!(fs::read(root.join("target")).unwrap(), b"data");
    }

    #[tokio::test]
    async fn pending_link_blocks_create_after_target_replacement() {
        let td = tempdir().unwrap();
        let root = td.path();
        fs::write(root.join("target"), b"old").unwrap();
        symlink("target", root.join("link")).unwrap();
        let backend = local(root);
        let streams = backend.capabilities().named_streams;
        let server = Server::public(backend).await;
        let mut c = server.client().await;
        let first = c.open("link", RW | DELETE, SHARE_ALL).await.unwrap();
        assert_eq!(c.set_delete(first, true).await, 0);
        replace_target(root);
        let mut attempts = vec![
            ("link", FILE_OPEN),
            ("link", FILE_OVERWRITE),
            ("link", FILE_SUPERSEDE),
        ];
        if streams {
            attempts.push(("link:s", FILE_OPEN_IF));
        }
        for (name, disposition) in attempts {
            let result = c
                .create(Create {
                    name,
                    disposition,
                    access: RW | DELETE,
                    ..Create::default()
                })
                .await;
            assert_eq!(
                result.unwrap_err(),
                ntstatus::STATUS_DELETE_PENDING,
                "{name} disposition {disposition}"
            );
        }
        assert_eq!(fs::read(root.join("target")).unwrap(), b"new");
        if streams {
            assert_eq!(
                c.open("target:s", RW, SHARE_ALL).await.unwrap_err(),
                ntstatus::STATUS_OBJECT_NAME_NOT_FOUND
            );
        }
        c.close(first).await;
        assert!(!root.join("link").is_symlink());
        assert_eq!(fs::read(root.join("target_old")).unwrap(), b"old");
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn failed_create_removes_the_new_referent_when_the_link_is_pending() {
        let td = tempdir().unwrap();
        let root = td.path();
        fs::write(root.join("target"), b"old").unwrap();
        symlink("target", root.join("link")).unwrap();
        let (backend, counters) = Probe::new(
            root,
            Counters {
                fail_eas_gate: Some(Semaphore::new(0)),
                ..Counters::default()
            },
        );
        let server = Server::public(backend).await;
        let mut a = server.client().await;
        let mut b = server.client().await;
        let first = a.open("link", RW | DELETE, SHARE_ALL).await.unwrap();
        fs::rename(root.join("target"), root.join("target_old")).unwrap();
        let create = Create {
            name: "link",
            disposition: FILE_OPEN_IF,
            ..create_with_eas()
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let mid = b.send_no_wait(Command::Create, &create.body()).await;
            counters.ea_started.notified().await;
            assert_eq!(a.set_delete(first, true).await, 0);
            a.close(first).await;
            assert!(root.join("link").is_symlink());
            counters.fail_eas_gate.as_ref().unwrap().add_permits(1);
            assert_eq!(
                b.recv(mid, Command::Create).await.0,
                ntstatus::STATUS_ACCESS_DENIED
            );
        })
        .await
        .unwrap();
        assert!(!root.join("target").exists());
        assert!(!root.join("link").is_symlink());
        assert_eq!(fs::read(root.join("target_old")).unwrap(), b"old");
    }

    #[tokio::test]
    async fn both_opens_share_disposition_after_target_replacement() {
        for clear in [false, true] {
            let td = tempdir().unwrap();
            let root = td.path();
            fs::write(root.join("target"), b"old").unwrap();
            symlink("target", root.join("link")).unwrap();
            let server = Server::public(local(root)).await;
            let mut a = server.client().await;
            let mut b = server.client().await;
            let first = a.open("link", RW | DELETE, SHARE_ALL).await.unwrap();
            replace_target(root);
            let second = b.open("link", RW | DELETE, SHARE_ALL).await.unwrap();
            assert_eq!(a.set_delete(first, true).await, 0);
            let info = b
                .query_file_info(second, FILE_STANDARD_INFORMATION)
                .await
                .unwrap();
            assert_eq!(info[20], 1);
            assert_eq!(
                b.rename(second, "moved", false).await,
                ntstatus::STATUS_ACCESS_DENIED
            );
            a.close(first).await;
            assert!(root.join("link").is_symlink());
            if clear {
                assert_eq!(b.set_delete(second, false).await, 0);
            }
            b.close(second).await;
            assert_eq!(root.join("link").is_symlink(), clear);
            assert_eq!(fs::read(root.join("target")).unwrap(), b"new");
            assert_eq!(fs::read(root.join("target_old")).unwrap(), b"old");
            if !clear {
                fs::write(root.join("link"), b"replacement").unwrap();
                let replacement = a.open("link", RW, SHARE_ALL).await.unwrap();
                a.close(replacement).await;
            }
        }
    }

    #[tokio::test]
    async fn delete_on_close_breaks_the_new_referents_handle_lease() {
        let td = tempdir().unwrap();
        let root = td.path();
        fs::write(root.join("target"), b"old").unwrap();
        symlink("target", root.join("link")).unwrap();
        let server = Server::public(local(root)).await;
        let mut a = server.client().await;
        let mut b = server.client().await;
        let first = a
            .open_with_options("link", RW | DELETE, FILE_DELETE_ON_CLOSE)
            .await
            .unwrap();
        replace_target(root);
        let held = b
            .create(leased("link", rqls_v1([1; 16], RWH)))
            .await
            .unwrap();
        assert_eq!(lease_reply(&held).unwrap().state, RWH);
        a.close(first).await;
        assert!(root.join("link").is_symlink());
        let notice = b.next_break(Duration::from_secs(5)).await.unwrap();
        assert_eq!(notice.new_lease_state & 2, 0);
        assert_eq!(b.ack(notice.lease_key, 0).await, 0);
        b.close(held.file_id).await;
        assert!(!root.join("link").is_symlink());
    }

    #[tokio::test]
    async fn replacement_entry_is_independent_of_pending_link() {
        let td = tempdir().unwrap();
        let root = td.path();
        fs::write(root.join("target"), b"data").unwrap();
        symlink("target", root.join("link")).unwrap();
        let server = Server::public(local(root)).await;
        let mut c = server.client().await;
        let first = c.open("link", RW | DELETE, SHARE_ALL).await.unwrap();
        assert_eq!(c.set_delete(first, true).await, 0);
        fs::rename(root.join("link"), root.join("saved")).unwrap();
        symlink("target", root.join("link")).unwrap();
        let second = c.open("link", RW | DELETE, SHARE_ALL).await.unwrap();
        c.close(first).await;
        assert!(root.join("link").is_symlink());
        assert_eq!(c.rename(second, "new", false).await, 0);
        c.close(second).await;
        assert!(root.join("new").is_symlink());
    }
}
