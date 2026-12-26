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

async fn rename(c: &mut Client, file: FileId, to: &str) -> u32 {
    let name = common::utf16le(to);
    let mut buf = vec![0u8; 16];
    buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
    buf.extend_from_slice(&name);
    c.set_info(file, FILE_RENAME_INFORMATION, buf).await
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
        rename(&mut a, first, "g.txt").await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(
        rename(&mut b, second, "g.txt").await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert!(root.join("f.txt").exists());
    assert!(!root.join("g.txt").exists());

    assert_eq!(rename(&mut b, link, "other.txt").await, 0);
    assert!(!root.join("link.txt").exists());
    assert!(root.join("other.txt").exists());
    b.close(link).await;

    assert_eq!(b.set_delete(second, false).await, 0);
    assert_eq!(rename(&mut a, first, "g.txt").await, 0);
    assert!(!root.join("f.txt").exists());
    a.close(first).await;
    b.close(second).await;

    let flagged = a
        .open_with_options("g.txt", RW | DELETE, FILE_DELETE_ON_CLOSE)
        .await
        .unwrap();
    assert_eq!(rename(&mut a, flagged, "h.txt").await, 0);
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
            rename(&mut c, f, to).await,
            ntstatus::STATUS_OBJECT_NAME_INVALID,
            "{to}"
        );
    }
    assert!(td.path().join("f.txt").exists());
    assert!(!td.path().join("g.txt").exists());
}

instances! {
    both: [],
    plain_only: [
        rename_with_a_root_directory_is_refused,
        rename_delete_pending_source_rejected,
        #[cfg(target_os = "linux")] disposition_counts_names_the_listing_hides,
        rename_to_a_stream_name_is_refused_on_a_share_without_streams,
        set_info_checks_the_open_first_then_the_request,
    ],
}
