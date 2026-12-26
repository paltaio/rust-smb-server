//! SET_INFO request validation.

use smb_server::ntstatus;
use smb_server::wire::messages::FileId;
use tempfile::tempdir;

use crate::common;
use crate::common::client::*;
use crate::instances;

async fn set_info_checks_the_open_first_then_the_request() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let f = c.open("f.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    let bogus = FileId::new(0xBAD, 0xBAD);

    assert_eq!(
        c.set_info_raw(bogus, INFO_SECURITY, 0, vec![0; 20]).await,
        ntstatus::STATUS_FILE_CLOSED
    );
    assert_eq!(
        c.set_info(bogus, 0x7F, vec![0; 8]).await,
        ntstatus::STATUS_FILE_CLOSED
    );
    assert_eq!(
        c.set_info(f, FILE_END_OF_FILE_INFORMATION, vec![]).await,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        c.set_info(f, FILE_STANDARD_INFORMATION, vec![0; 24]).await,
        ntstatus::STATUS_INVALID_INFO_CLASS
    );
    assert_eq!(
        c.set_info(f, 0x7F, vec![0; 8]).await,
        ntstatus::STATUS_INVALID_INFO_CLASS
    );
    assert_eq!(
        c.set_info(f, FILE_LINK_INFORMATION, vec![0; 24]).await,
        ntstatus::STATUS_NOT_SUPPORTED
    );
}

async fn rename_with_a_root_directory_is_refused() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"data").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let f = c.open("f.txt", RW | DELETE, SHARE_ALL).await.unwrap();

    let name = common::utf16le("g.txt");
    let mut buf = vec![0u8; 20];
    buf[8] = 5; // RootDirectory
    buf[16..20].copy_from_slice(&(name.len() as u32).to_le_bytes());
    buf.extend_from_slice(&name);
    assert_eq!(
        c.set_info(f, FILE_RENAME_INFORMATION, buf.clone()).await,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    // A FileNameLength past the buffer.
    buf[8] = 0;
    buf[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        c.set_info(f, FILE_RENAME_INFORMATION, buf).await,
        ntstatus::STATUS_INFO_LENGTH_MISMATCH
    );
    assert!(td.path().join("f.txt").exists());
}

async fn rename_checks_the_replacement_of_a_stale_hard_link() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("a"), b"source").unwrap();
    std::fs::hard_link(root.join("a"), root.join("b")).unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let a = c.open("a", RW | DELETE, SHARE_ALL).await.unwrap();
    let stale = c.open("b", RW | DELETE, SHARE_ALL).await.unwrap();
    std::fs::remove_file(root.join("b")).unwrap();
    std::fs::write(root.join("b"), b"target").unwrap();
    let b = c.open("b", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(c.set_delete(b, true).await, 0);
    assert_eq!(
        c.rename(a, "b", true).await,
        ntstatus::STATUS_DELETE_PENDING
    );
    assert_eq!(std::fs::read(root.join("a")).unwrap(), b"source");
    assert_eq!(std::fs::read(root.join("b")).unwrap(), b"target");
    assert_eq!(c.set_delete(b, false).await, 0);
    assert_eq!(c.rename(a, "b", true).await, ntstatus::STATUS_ACCESS_DENIED);
    c.close(b).await;
    c.close(stale).await;
    c.close(a).await;
}

async fn rename_onto_an_open_sibling_of_a_marked_link() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"new").unwrap();
    std::fs::write(root.join("a"), b"old").unwrap();
    std::fs::hard_link(root.join("a"), root.join("b")).unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let source = c.open("source", RW | DELETE, SHARE_ALL).await.unwrap();
    let a = c.open("a", RW | DELETE, SHARE_ALL).await.unwrap();
    let b = c.open("b", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(c.set_delete(a, true).await, 0);
    assert_eq!(
        c.rename(source, "b", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    c.close(a).await;
    c.close(b).await;
    c.close(source).await;
    assert_eq!(std::fs::read(root.join("source")).unwrap(), b"new");
    assert_eq!(std::fs::read(root.join("b")).unwrap(), b"old");
}

async fn rename_cannot_replace_a_pending_directory() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::create_dir(root.join("source")).unwrap();
    std::fs::create_dir(root.join("target")).unwrap();
    let (backend, counters) = Probe::new(
        root,
        Counters {
            unlink_gate: Some(tokio::sync::Semaphore::new(0)),
            ..Counters::default()
        },
    );
    let server = Server::public(backend).await;
    let mut other = server.client().await;
    let mut c = server.client().await;
    let source = c
        .open_with_options("source", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    let target = other
        .open_with_options("target", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    assert_eq!(other.set_delete(target, true).await, 0);
    assert_eq!(
        c.rename(source, "target", false).await,
        ntstatus::STATUS_OBJECT_NAME_COLLISION
    );
    assert_eq!(
        c.rename(source, "target", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert!(root.join("source").is_dir());
    assert!(root.join("target").is_dir());
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(other.close(target), async {
            counters.unlink_started.notified().await;
            assert_eq!(
                c.rename(source, "target", true).await,
                ntstatus::STATUS_ACCESS_DENIED
            );
            counters.unlink_gate.as_ref().unwrap().add_permits(1);
        });
    })
    .await
    .expect("rename must return while directory removal is blocked");
    c.close(source).await;
}

async fn rename_cannot_replace_a_pending_file_made_read_only() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"new").unwrap();
    std::fs::write(root.join("target"), b"old").unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let source = c.open("source", RW | DELETE, SHARE_ALL).await.unwrap();
    let target = c.open("target", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(c.set_delete(target, true).await, 0);
    let mut basic = vec![0; 40];
    basic[32..36].copy_from_slice(&FILE_ATTRIBUTE_READONLY.to_le_bytes());
    assert_eq!(c.set_info(target, FILE_BASIC_INFORMATION, basic).await, 0);
    assert_eq!(
        c.rename(source, "target", false).await,
        ntstatus::STATUS_OBJECT_NAME_COLLISION
    );
    assert_eq!(
        c.rename(source, "target", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(std::fs::read(root.join("source")).unwrap(), b"new");
    assert_eq!(std::fs::read(root.join("target")).unwrap(), b"old");
    c.close(target).await;
    c.close(source).await;
}

async fn rename_delete_pending_target_status() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"new").unwrap();
    std::fs::write(root.join("target"), b"old").unwrap();
    std::fs::hard_link(root.join("target"), root.join("link")).unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let source = c.open("source", RW | DELETE, SHARE_ALL).await.unwrap();
    let target = c.open("target", RW | DELETE, SHARE_ALL).await.unwrap();
    let link = c.open("link", RW | DELETE, SHARE_ALL).await.unwrap();

    assert_eq!(c.set_delete(target, true).await, 0);
    assert_eq!(
        c.rename(source, "target", false).await,
        ntstatus::STATUS_OBJECT_NAME_COLLISION
    );
    assert_eq!(
        c.rename(source, "target", true).await,
        ntstatus::STATUS_DELETE_PENDING
    );
    assert_eq!(std::fs::read(root.join("source")).unwrap(), b"new");
    assert_eq!(std::fs::read(root.join("target")).unwrap(), b"old");

    assert_eq!(c.rename(link, "target", true).await, 0);
    assert!(!root.join("link").exists());
    assert_eq!(std::fs::read(root.join("target")).unwrap(), b"old");
    c.close(link).await;
    c.close(target).await;
    assert!(!root.join("target").exists());
    c.close(source).await;
}

async fn rename_delete_pending_source_rejected() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("f.txt"), b"data").unwrap();
    std::fs::hard_link(root.join("f.txt"), root.join("link.txt")).unwrap();
    let server = Server::public(local(root)).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let first = a.open("f.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    let second = b.open("f.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    let link = b.open("link.txt", RW | DELETE, SHARE_ALL).await.unwrap();

    assert_eq!(a.set_delete(first, true).await, 0);
    assert_eq!(
        a.rename(first, "g.txt", false).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(
        b.rename(second, "g.txt", false).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert!(root.join("f.txt").exists());
    assert!(!root.join("g.txt").exists());

    assert_eq!(b.rename(link, "other.txt", false).await, 0);
    assert!(!root.join("link.txt").exists());
    assert!(root.join("other.txt").exists());
    b.close(link).await;

    assert_eq!(b.set_delete(second, false).await, 0);
    assert_eq!(a.rename(first, "g.txt", false).await, 0);
    assert!(!root.join("f.txt").exists());
    a.close(first).await;
    b.close(second).await;

    let flagged = a
        .open_with_options("g.txt", RW | DELETE, FILE_DELETE_ON_CLOSE)
        .await
        .unwrap();
    assert_eq!(a.rename(flagged, "h.txt", false).await, 0);
    assert!(root.join("h.txt").exists());
    a.close(flagged).await;
    assert!(!root.join("h.txt").exists());
    assert_eq!(std::fs::read(root.join("other.txt")).unwrap(), b"data");
}

#[cfg(target_os = "linux")]
async fn disposition_counts_names_the_listing_hides() {
    let td = tempdir().unwrap();
    std::fs::create_dir(td.path().join("d")).unwrap();
    std::fs::write(td.path().join("d").join("a:b"), b"x").unwrap();
    let server = Server::public(local(td.path())).await;
    let mut c = server.client().await;
    let dir = c
        .create(Create {
            name: "d",
            access: RW | DELETE,
            options: FILE_DIRECTORY_FILE,
            ..Create::default()
        })
        .await
        .unwrap()
        .file_id;
    assert_eq!(
        c.set_delete(dir, true).await,
        ntstatus::STATUS_DIRECTORY_NOT_EMPTY
    );
    c.close(dir).await;
    assert!(td.path().join("d").join("a:b").exists());
}

async fn rename_to_a_stream_name_is_refused_on_a_share_without_streams() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"data").unwrap();
    let share = smb_server::Share::new("share", local(td.path()))
        .public()
        .named_streams(false);
    let server = Server::start(smb_server::SmbServer::builder().share(share)).await;
    let mut c = server.client().await;
    let f = c.open("f.txt", RW | DELETE, SHARE_ALL).await.unwrap();

    for to in [
        ":s",
        ":s:$DATA",
        "g.txt:s",
        "g.txt::$DATA",
        "g.txt::$INDEX_ALLOCATION",
        "g.txt:",
    ] {
        assert_eq!(
            c.rename(f, to, false).await,
            ntstatus::STATUS_OBJECT_NAME_INVALID,
            "{to}"
        );
    }
    assert!(td.path().join("f.txt").exists());
    assert!(!td.path().join("g.txt").exists());
}

#[cfg(unix)]
async fn alias_open_nested_link_and_hardlink_rename_checks() {
    use crate::common::lease::*;
    use std::os::unix::fs::symlink;

    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::create_dir_all(root.join("dir/sub")).unwrap();
    symlink("dir", root.join("link")).unwrap();
    symlink("dir/sub", root.join("nested")).unwrap();
    std::fs::write(root.join("dir/f.txt"), b"old").unwrap();
    std::fs::write(root.join("other.txt"), b"new").unwrap();
    std::fs::write(root.join("dir/sub/f.txt"), b"child").unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let alias = c.open("link\\f.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    let other = c.open("other.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(
        c.rename(other, "dir\\f.txt", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(c.set_delete(alias, true).await, 0);
    assert_eq!(
        c.rename(other, "dir\\f.txt", true).await,
        ntstatus::STATUS_DELETE_PENDING
    );
    assert_eq!(std::fs::read(root.join("dir/f.txt")).unwrap(), b"old");
    assert_eq!(std::fs::read(root.join("other.txt")).unwrap(), b"new");
    assert_eq!(c.set_delete(alias, false).await, 0);
    c.close(other).await;

    let direct = c.open("dir\\f.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(c.set_delete(alias, true).await, 0);
    assert_eq!(
        c.rename(direct, "dir\\g.txt", false).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(c.set_delete(direct, false).await, 0);
    assert_eq!(c.rename(direct, "dir\\g.txt", false).await, 0);
    assert_eq!(std::fs::read(root.join("dir/g.txt")).unwrap(), b"old");
    assert_eq!(c.set_delete(alias, true).await, 0);
    c.close(alias).await;
    assert!(root.join("dir/g.txt").exists());
    c.close(direct).await;
    assert!(!root.join("dir/g.txt").exists());

    let child = c.open("nested\\f.txt", RW, SHARE_ALL).await.unwrap();
    for name in ["dir", "dir\\sub"] {
        let dir = c
            .open_with_options(name, DELETE | FILE_READ_ATTRIBUTES, FILE_DIRECTORY_FILE)
            .await
            .unwrap();
        assert_eq!(
            c.rename(dir, "moved", false).await,
            ntstatus::STATUS_ACCESS_DENIED
        );
        c.close(dir).await;
    }
    c.close(child).await;

    let mut holder = server.client().await;
    let rh = LEASE_READ_CACHING | LEASE_HANDLE_CACHING;
    for (key, source, options, to, replace) in [
        ([0xa1; 16], "other.txt", 0, "dir\\sub\\f.txt", true),
        ([0xa2; 16], "dir", FILE_DIRECTORY_FILE, "moved", false),
    ] {
        let leased = holder
            .create(leased("nested\\f.txt", rqls_v1(key, rh)))
            .await
            .unwrap();
        assert_eq!(lease_reply(&leased).unwrap().state, rh);
        let source = c
            .open_with_options(source, DELETE | FILE_READ_ATTRIBUTES, options)
            .await
            .unwrap();
        let (status, ()) = tokio::join!(c.rename(source, to, replace), async {
            let notice = holder
                .next_break(std::time::Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(notice.lease_key, key);
            assert_eq!(notice.new_lease_state, LEASE_READ_CACHING);
            holder.close(leased.file_id).await;
        });
        assert_eq!(status, 0);
        c.close(source).await;
    }
    assert_eq!(std::fs::read(root.join("moved/sub/f.txt")).unwrap(), b"new");

    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("a.txt"), b"shared").unwrap();
    std::fs::hard_link(root.join("a.txt"), root.join("sub/b.txt")).unwrap();
    let a = c.open("a.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    let b = c.open("sub\\b.txt", RW | DELETE, SHARE_ALL).await.unwrap();
    assert_eq!(c.rename(a, "c.txt", false).await, 0);
    assert_eq!(c.set_delete(b, true).await, 0);
    assert_eq!(c.rename(a, "sub\\b.txt", true).await, 0);
    assert!(!root.join("c.txt").exists());
    assert_eq!(std::fs::read(root.join("sub/b.txt")).unwrap(), b"shared");
    c.close(a).await;
    c.close(b).await;
    assert!(!root.join("sub/b.txt").exists());
}

#[cfg(unix)]
async fn replacement_needs_no_data_access_to_the_destination() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("other"), b"open").unwrap();
    rustix::fs::mkfifoat(rustix::fs::CWD, root.join("fifo"), rustix::fs::Mode::RUSR).unwrap();
    symlink("../outside", root.join("link")).unwrap();
    std::fs::write(root.join("unreadable"), b"old").unwrap();
    std::fs::set_permissions(
        root.join("unreadable"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let (backend, counters) = Probe::new(root, Counters::default());
    let server = Server::public(backend).await;
    let mut c = server.client().await;
    let other = c.open("other", RW, SHARE_ALL).await.unwrap();
    for name in ["fifo", "link", "unreadable"] {
        std::fs::write(root.join("source"), b"new").unwrap();
        let source = c.open("source", RW | DELETE, SHARE_ALL).await.unwrap();
        let attempts = Counters::get(&counters.open_attempts);
        assert_eq!(c.rename(source, name, true).await, 0, "{name}");
        assert_eq!(Counters::get(&counters.open_attempts), attempts);
        assert_eq!(std::fs::read(root.join(name)).unwrap(), b"new");
        c.close(source).await;
    }
    c.close(other).await;
}

#[cfg(unix)]
async fn moving_a_directory_leaves_its_pending_symlink_at_the_old_name() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::create_dir(root.join("dir")).unwrap();
    std::os::unix::fs::symlink("dir", root.join("link")).unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let dir = c
        .open_with_options("dir", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    let link = c
        .open_with_options("link", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    assert_eq!(c.set_delete(link, true).await, 0);
    assert_eq!(c.rename(dir, "moved", false).await, 0);
    c.close(link).await;
    c.close(dir).await;
    assert!(root.join("moved").is_dir());
    assert!(!root.join("link").is_symlink());
}

#[cfg(unix)]
async fn moving_a_symlink_keeps_the_directory_handle_on_its_target() {
    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::create_dir(root.join("dir")).unwrap();
    std::os::unix::fs::symlink("dir", root.join("link")).unwrap();
    let server = Server::public(local(root)).await;
    let mut c = server.client().await;
    let dir = c
        .open_with_options("dir", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    let link = c
        .open_with_options("link", RW | DELETE, FILE_DIRECTORY_FILE)
        .await
        .unwrap();
    assert_eq!(c.rename(link, "moved_link", false).await, 0);
    assert_eq!(c.rename(dir, "moved_dir", false).await, 0);
    assert!(root.join("moved_link").is_symlink());
    assert!(root.join("moved_dir").is_dir());
    c.close(link).await;
    c.close(dir).await;
}

async fn failed_target_resolution_leaves_both_files_and_opens_intact() {
    use std::sync::atomic::Ordering;

    let td = tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"new").unwrap();
    std::fs::write(root.join("target"), b"old").unwrap();
    let (backend, counters) = Probe::new(root, Counters::default());
    let server = Server::public(backend).await;
    let mut c = server.client().await;
    let source = c.open("source", RW | DELETE, SHARE_ALL).await.unwrap();
    let target = c.open("target", RW | DELETE, SHARE_ALL).await.unwrap();
    counters.fail_resolution.store(true, Ordering::SeqCst);
    assert_eq!(
        c.rename(source, "target", true).await,
        ntstatus::STATUS_NOT_SUPPORTED
    );
    assert_eq!(
        Counters::get(&counters.opens) - Counters::get(&counters.closes),
        2
    );
    assert_eq!(std::fs::read(root.join("source")).unwrap(), b"new");
    assert_eq!(std::fs::read(root.join("target")).unwrap(), b"old");
    assert_eq!(
        c.rename(source, "target", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    c.close(target).await;
    assert_eq!(c.rename(source, "target", true).await, 0);
    c.close(source).await;
}

instances! {
    both: [],
    plain_only: [
        #[cfg(unix)] replacement_needs_no_data_access_to_the_destination,
        #[cfg(unix)] moving_a_directory_leaves_its_pending_symlink_at_the_old_name,
        #[cfg(unix)] moving_a_symlink_keeps_the_directory_handle_on_its_target,
        failed_target_resolution_leaves_both_files_and_opens_intact,
        #[cfg(unix)] alias_open_nested_link_and_hardlink_rename_checks,
        rename_checks_the_replacement_of_a_stale_hard_link,
        rename_onto_an_open_sibling_of_a_marked_link,
        rename_cannot_replace_a_pending_directory,
        rename_cannot_replace_a_pending_file_made_read_only,
        rename_with_a_root_directory_is_refused,
        rename_delete_pending_source_rejected,
        rename_delete_pending_target_status,
        #[cfg(target_os = "linux")] disposition_counts_names_the_listing_hides,
        rename_to_a_stream_name_is_refused_on_a_share_without_streams,
        set_info_checks_the_open_first_then_the_request,
    ],
}
