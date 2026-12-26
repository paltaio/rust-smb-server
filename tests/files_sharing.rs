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
    for replace in [false, true] {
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
            ..Create::default()
        };
        let mid = b.send_no_wait(Command::Create, &overwrite.body()).await;
        tokio::time::timeout(Duration::from_secs(5), b.recv_interim(mid))
            .await
            .expect("overwrite must wait for the lease break");
        a.close(held.file_id).await;
        assert_eq!(a.rename(mover.file_id, "old.txt", false).await, 0);
        if replace {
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
            c.open("f.txt", RW, 0).await.unwrap();
        }
        a.close(mover.file_id).await;

        let (status, _) = b.recv(mid, Command::Create).await;
        if replace {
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
