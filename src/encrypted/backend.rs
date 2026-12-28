//! The backend type and its `ShareBackend` implementation.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use super::cache::{LongNames, MAX_CACHED_NAMES, MAX_LONG_NAMES, NameCache};
use super::format::BlockShift;
use super::keys::KeySchedule;
use super::locks::Locks;
use super::node::{NameMatch, NodeTable, path_key};
use super::scan::Hold;
use super::unlink::Unlink;
use crate::backend::{
    BackendCapabilities, Handle, OpenAction, OpenOptions, PathResolution, RenameOutcome,
    ShareBackend, VolumeInfo,
};
use crate::error::{SmbError, SmbResult};
use crate::path::SmbPath;

/// Longest name a client can give, in characters.
const MAX_CLIENT_NAME_LEN: u32 = 255;

/// Serves the files of another backend with their contents encrypted, and by
/// default their names too, under a 32-byte key. The inner backend stores
/// ciphertext; clients see plaintext.
///
/// The root of the inner backend holds one object that is not a file of the
/// share, the marker `.smb-encryption`. It records the settings the share was
/// made with and a check value of the key.
/// [`build`](crate::EncryptedBackendBuilder::build) writes it into an empty
/// root and reads it from any other, so a wrong key, or settings that differ
/// from the share's, fail the build. A root with entries and no marker fails
/// it too, unless
/// [`restore_marker`](crate::EncryptedBackendBuilder::restore_marker) is set.
///
/// The block size, whether names are encrypted and the long-name threshold
/// are fixed when the share is made. The key is not stored anywhere, and the
/// data cannot be read without it. Give each share a key of its own. With
/// one key, a stored file copied into another share's storage reads back
/// through that share when both use the same block size.
///
/// File sizes, times and attributes, the shape of the tree and the length of
/// every name stay visible in the inner backend.
///
/// A read of a block that fails authentication returns
/// [`SmbError::Io`](crate::SmbError::Io), which clients see as
/// STATUS_UNEXPECTED_IO_ERROR. A crash can leave the block being written
/// unreadable.
///
/// With encrypted names over an `S3Backend`, build that backend with
/// `case_insensitive(false)`.
///
/// The backend reports no named streams and no extended attributes, and
/// answers [`copy_range`](ShareBackend::copy_range) and
/// [`clone_range`](ShareBackend::clone_range) with
/// [`NotSupported`](crate::SmbError::NotSupported).
///
/// Clones share all state, so several shares can serve one encrypted tree
/// through clones of one backend. Two backends built separately over one
/// tree are not supported.
///
/// ```no_run
/// use smb_server::{Access, EncryptedBackend, Share, ShareBackend, SmbServer};
/// # async fn run<B: ShareBackend>(inner: B, key: [u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
/// let vault = EncryptedBackend::builder(inner, key).build().await?;
/// SmbServer::builder()
///     .listen("0.0.0.0:4445".parse()?)
///     .user("alice", "password")
///     .share(Share::new("vault", vault).user("alice", Access::ReadWrite))
///     .build()?
///     .serve()
///     .await?;
/// # Ok(()) }
/// ```
pub struct EncryptedBackend<B> {
    pub(super) shared: Arc<Shared<B>>,
}

/// What the clones of a backend share.
pub(super) struct Shared<B> {
    pub(super) inner: B,
    pub(super) keys: KeySchedule,
    pub(super) settings: Settings,
    /// The files and directories that handles have open.
    pub(super) nodes: Arc<NodeTable>,
    pub(super) locks: Locks,
    /// The decoded names of directories, when names are encrypted.
    pub(super) names: NameCache,
    pub(super) long_names: LongNames,
}

impl<B: ShareBackend> Shared<B> {
    /// How stored paths compare: as they are when names are encrypted, else
    /// the way the inner backend compares names.
    pub(super) fn name_match(&self) -> NameMatch {
        if self.settings.encrypt_names || self.inner.capabilities().case_sensitive {
            NameMatch::Exact
        } else {
            NameMatch::Folded
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Settings {
    pub(super) encrypt_names: bool,
    /// Encrypted names match without regard to case; false when names are
    /// not encrypted.
    pub(super) case_insensitive: bool,
    pub(super) block_shift: BlockShift,
    /// Longest stored name; 0 when names are not encrypted.
    pub(super) long_name_threshold: u8,
    pub(super) name_cache_ttl: Duration,
}

impl<B> EncryptedBackend<B> {
    pub(super) fn new(inner: B, keys: KeySchedule, settings: Settings) -> Self {
        Self {
            shared: Arc::new(Shared {
                inner,
                keys,
                settings,
                nodes: NodeTable::new(),
                locks: Locks::new(),
                names: NameCache::new(settings.name_cache_ttl, MAX_CACHED_NAMES),
                long_names: LongNames::new(MAX_LONG_NAMES),
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn node_count(&self) -> usize {
        self.shared.nodes.len()
    }
}

impl<B> Clone for EncryptedBackend<B> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<B> fmt::Debug for EncryptedBackend<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let settings = &self.shared.settings;
        f.debug_struct("EncryptedBackend")
            .field("encrypt_names", &settings.encrypt_names)
            .field("case_insensitive", &settings.case_insensitive)
            .field("block_size", &settings.block_shift.block_size())
            .field("long_name_threshold", &settings.long_name_threshold)
            .field("name_cache_ttl", &settings.name_cache_ttl)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl<B: ShareBackend> ShareBackend for EncryptedBackend<B> {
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
        let (handle, action) = self
            .open_handle_with_mode(path, opts, metadata_only)
            .await?;
        Ok((Box::new(handle), action))
    }

    async fn resolve_path(&self, path: &SmbPath) -> SmbResult<PathResolution> {
        let _tree = self.shared.locks.tree.read().await;
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return self.shared.inner.resolve_path(path).await;
        };
        if !self.shared.settings.encrypt_names {
            let names = self.shared.name_match();
            if parent.is_root() && super::clear::is_marker_name(name, names) {
                return Ok(PathResolution::default());
            }
            return self.shared.inner.resolve_path(path).await;
        }
        let stored = self.stored_name(name)?;
        self.in_parent(&parent, &|dir| {
            let stored = &stored;
            Box::pin(async move {
                // Exact metadata probes can race an unlink holding the directory lock.
                let mut result = self
                    .shared
                    .inner
                    .resolve_path(&dir.stored.join(stored)?)
                    .await?;
                if !result.supported {
                    return Ok(result);
                }
                if result.entry_index == 0 && self.shared.settings.case_insensitive {
                    let lock = self
                        .shared
                        .locks
                        .directory(path_key(&dir.stored, NameMatch::Exact));
                    let _held = lock.acquire(false).await;
                    let Some(names) = self.names_of(&dir.stored, Hold::Lock).await? else {
                        return Err(crate::SmbError::PathNotFound);
                    };
                    if let Some(entry) = names.entry(name, stored)
                        && entry.stored != *stored
                    {
                        result = self
                            .shared
                            .inner
                            .resolve_path(&dir.stored.join(&entry.stored)?)
                            .await?;
                    }
                }
                result.canonical = None;
                result.stored_leaf = false;
                result.missing_referent = None;
                Ok(result)
            })
        })
        .await
    }

    async fn can_delete(&self, path: &SmbPath) -> SmbResult<()> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(SmbError::AccessDenied);
        };
        let _tree = self.shared.locks.tree.read().await;
        if !self.shared.settings.encrypt_names {
            if parent.is_root() && super::clear::is_marker_name(name, self.shared.name_match()) {
                return Err(SmbError::NotFound);
            }
            return self.shared.inner.can_delete(path).await;
        }
        self.in_parent(&parent, &|dir| {
            Box::pin(async move {
                let lock = self
                    .shared
                    .locks
                    .directory(path_key(&dir.stored, NameMatch::Exact));
                let _held = lock.acquire(false).await;
                let mut stored = self.stored_name(name)?;
                if self.shared.settings.case_insensitive {
                    let names = self
                        .names_of(&dir.stored, Hold::Lock)
                        .await?
                        .ok_or(SmbError::PathNotFound)?;
                    if let Some(entry) = names.entry(name, &stored) {
                        stored = entry.stored;
                    }
                }
                let at = dir.stored.join(&stored)?;
                self.shared.inner.can_delete(&at).await
            })
        })
        .await
    }

    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.unlink_path(path, Unlink::Path).await
    }

    async fn unlink_open(&self, path: &SmbPath, index: u64) -> SmbResult<()> {
        self.unlink_path(path, Unlink::Open(index)).await
    }

    async fn unlink_open_entry(&self, path: &SmbPath, index: u64, symlink: bool) -> SmbResult<()> {
        self.unlink_path(path, Unlink::Entry(index, symlink)).await
    }

    async fn rename(&self, from: &SmbPath, to: &SmbPath, replace_if_exists: bool) -> SmbResult<()> {
        crate::backend::rename_with_retry(self, from, to, replace_if_exists).await
    }

    async fn rename_entry(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        replace_if_exists: bool,
    ) -> SmbResult<RenameOutcome> {
        self.rename_open_entry(from, to, replace_if_exists, 0).await
    }

    #[doc(hidden)]
    async fn rename_open_entry(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        replace_if_exists: bool,
        expected_source_index: u64,
    ) -> SmbResult<RenameOutcome> {
        self.rename_path(from, to, replace_if_exists, expected_source_index)
            .await
    }

    fn capabilities(&self) -> BackendCapabilities {
        let inner = self.shared.inner.capabilities();
        let settings = &self.shared.settings;
        BackendCapabilities {
            case_sensitive: if settings.encrypt_names {
                !settings.case_insensitive
            } else {
                inner.case_sensitive
            },
            named_streams: false,
            extended_attributes: false,
            block_cloning: false,
            ..inner
        }
    }

    async fn volume_info(&self) -> SmbResult<VolumeInfo> {
        let mut volume = self.shared.inner.volume_info().await?;
        if self.shared.settings.encrypt_names {
            volume.max_name_length = MAX_CLIENT_NAME_LEN;
        }
        Ok(volume)
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{
        Reporting, build, key, key_schedule, many_names, names_settings, read_only,
    };
    use super::*;
    use crate::backend::OpenIntent;
    use crate::tests::memfs::MemFsBackend;
    use crate::tests::util::{dir_opts, opts, path};

    async fn built(files: &MemFsBackend) -> EncryptedBackend<MemFsBackend> {
        build(files, |builder| builder).await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn rename_entry_propagates_the_retry_marker_in_both_name_modes() {
        use crate::backend::RetryRename;
        use crate::tests::faulty::Faulty;

        for encrypted in [false, true] {
            let inner = Faulty::new(MemFsBackend::new());
            let backend = EncryptedBackend::builder(inner.clone(), key())
                .encrypt_names(encrypted)
                .build()
                .await
                .unwrap();
            let from = path("source");
            let to = path("target");
            let (file, _) = backend.open(&from, opts(OpenIntent::Create)).await.unwrap();
            file.close().await.unwrap();
            let refuse = || inner.fail_rename(1, SmbError::Io(std::io::Error::other(RetryRename)));
            refuse();
            let error = backend.rename_entry(&from, &to, false).await.unwrap_err();
            assert!(RetryRename::matches(&error));
            assert_eq!(inner.renames(), 1);
            refuse();
            backend.rename(&from, &to, false).await.unwrap();
            assert_eq!(inner.renames(), 3);
        }
    }

    #[cfg(feature = "localfs")]
    #[tokio::test]
    async fn rename_reports_the_surviving_entry_in_both_name_modes() {
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as symlink;

        for (encrypted, folded, checked) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let inner = crate::LocalFsBackend::new(root.path()).unwrap();
            let backend = EncryptedBackend::builder(inner, key())
                .encrypt_names(encrypted)
                .case_insensitive(folded)
                .build()
                .await
                .unwrap();
            let stored = |name: &str| {
                if encrypted {
                    backend.stored_name(name).unwrap()
                } else {
                    name.to_owned()
                }
            };
            let file = stored("file");
            let link = root.path().join(stored("link"));
            std::fs::write(root.path().join(&file), b"data").unwrap();
            symlink(&file, &link).unwrap();
            let (destination, _) = backend
                .open_handle(&path("file"), opts(OpenIntent::Open))
                .await
                .unwrap();
            let to = if folded { "FILE" } else { "file" };
            let from = path("link");
            let outcome = if checked {
                let index = backend.resolve_path(&from).await.unwrap().entry_index;
                assert_ne!(index, 0);
                backend
                    .rename_open_entry(&from, &path(to), true, index)
                    .await
            } else {
                backend.rename_entry(&from, &path(to), true).await
            }
            .unwrap();
            assert_eq!(outcome, RenameOutcome::KeptDestination);
            assert!(!destination.node().is_detached());
            assert_eq!(destination.node().path(), path(&stored(to)));
            Box::new(destination).close().await.unwrap();
            assert!(!link.is_symlink());
            assert!(root.path().join(stored(to)).is_file());
            let outcome = backend
                .rename_entry(&path(to), &path("moved"), false)
                .await
                .unwrap();
            assert_eq!(outcome, RenameOutcome::Moved);
            assert_eq!(
                std::fs::read(root.path().join(stored("moved"))).unwrap(),
                b"data"
            );
        }
    }

    #[cfg(all(unix, feature = "localfs"))]
    #[tokio::test]
    async fn conditional_unlink_keeps_a_replacement_link_in_both_name_modes() {
        for encrypted in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let inner = crate::LocalFsBackend::new(root.path()).unwrap();
            let backend = EncryptedBackend::builder(inner, key())
                .encrypt_names(encrypted)
                .build()
                .await
                .unwrap();
            let name = path("file");
            let (file, _) = backend.open(&name, opts(OpenIntent::Create)).await.unwrap();
            let index = file.stat().await.unwrap().file_index;
            file.close().await.unwrap();
            let stored = root.path().join(if encrypted {
                backend.stored_name("file").unwrap()
            } else {
                "file".to_owned()
            });
            let saved = root.path().join("saved");
            std::fs::rename(&stored, &saved).unwrap();
            std::os::unix::fs::symlink("saved", &stored).unwrap();
            assert!(matches!(
                backend.unlink_open_entry(&name, index, false).await,
                Err(SmbError::NotFound)
            ));
            assert!(stored.is_symlink());
            backend.unlink_open(&name, index).await.unwrap();
            assert!(!stored.is_symlink());
            assert!(saved.is_file());
        }
    }

    #[tokio::test]
    async fn can_delete_keeps_a_warm_listing_on_a_miss() {
        use super::super::testing::{names_over, open};
        use crate::tests::faulty::Faulty;

        let inner = Faulty::new(MemFsBackend::new());
        let layer = names_over(inner.clone()).await;
        open(&layer, "Existing", OpenIntent::Create).await;
        let before = layer.shared.names.fresh("").unwrap();
        let listings = inner.list_calls().len();

        layer.can_delete(&path("New")).await.unwrap();
        assert_eq!(inner.list_calls().len(), listings);
        assert!(Arc::ptr_eq(&before, &layer.shared.names.fresh("").unwrap()));
    }

    #[cfg(all(unix, feature = "localfs"))]
    #[tokio::test]
    async fn can_delete_forwarded_for_both_name_modes() {
        use crate::ntstatus::{STATUS_ACCESS_DENIED, STATUS_SUCCESS};
        use crate::tests::streams::delete_pair;
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        if rustix::process::geteuid().is_root() {
            return;
        }
        let mut denied = Vec::new();
        for encrypted in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let inner = crate::LocalFsBackend::new(root.path()).unwrap();
            let backend = EncryptedBackend::builder(inner, key())
                .encrypt_names(encrypted)
                .build()
                .await
                .unwrap();
            let (dir, _) = backend
                .open(&path("dir"), dir_opts(OpenIntent::Create))
                .await
                .unwrap();
            dir.close().await.unwrap();
            let parent = root.path().join(if encrypted {
                backend.stored_name("dir").unwrap()
            } else {
                "dir".to_owned()
            });
            let first = r"dir\one";
            let second = format!("dir\\{}", "a".repeat(200));
            for name in [first, &second] {
                let (file, _) = backend
                    .open(&path(name), opts(OpenIntent::Create))
                    .await
                    .unwrap();
                file.write(0, b"keep").await.unwrap();
                file.close().await.unwrap();
            }

            set_permissions(&parent, Permissions::from_mode(0o555)).unwrap();
            let lookup = if encrypted { r"DIR\ONE" } else { first };
            let check = backend.can_delete(&path(lookup)).await;
            denied.push(delete_pair(backend.clone(), first, &second).await);
            set_permissions(&parent, Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(check, Err(SmbError::AccessDenied)));
            backend.can_delete(&path(lookup)).await.unwrap();
            for name in [first, &second] {
                let (file, _) = backend
                    .open(&path(name), opts(OpenIntent::Open))
                    .await
                    .unwrap();
                assert_eq!(&file.read(0, 4).await.unwrap()[..], b"keep");
                file.close().await.unwrap();
            }
            assert_eq!(
                delete_pair(backend.clone(), first, &second).await,
                [STATUS_SUCCESS; 2]
            );
            for name in [first, &second] {
                assert!(matches!(
                    backend.open(&path(name), opts(OpenIntent::Open)).await,
                    Err(SmbError::NotFound)
                ));
            }
        }
        assert_eq!(
            denied, [[STATUS_ACCESS_DENIED; 2]; 2],
            "[CREATE, SET_INFO] by name mode"
        );
    }

    #[cfg(feature = "localfs")]
    #[tokio::test]
    async fn resolving_new_names_reuses_the_directory_listing() {
        let root = tempfile::tempdir().unwrap();
        let inner =
            crate::tests::faulty::Faulty::new(crate::LocalFsBackend::new(root.path()).unwrap());
        let layer = EncryptedBackend::builder(inner, key())
            .build()
            .await
            .unwrap();
        let inner = &layer.shared.inner;
        let before = inner.list_calls().len();
        for name in ["one", "two", "three"] {
            let at = path(name);
            assert_eq!(layer.resolve_path(&at).await.unwrap().entry_index, 0);
            let (handle, _) = layer.open(&at, opts(OpenIntent::Create)).await.unwrap();
            handle.close().await.unwrap();
            assert_eq!(inner.list_calls().len(), before + 1);
        }
        assert_ne!(
            layer.resolve_path(&path("ONE")).await.unwrap().entry_index,
            0
        );
        assert_eq!(inner.list_calls().len(), before + 1);
    }

    #[cfg(feature = "localfs")]
    #[tokio::test]
    async fn ancestor_indexes_follow_the_stored_directories_in_both_name_modes() {
        for encrypted in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let inner = crate::LocalFsBackend::new(root.path()).unwrap();
            let backend = EncryptedBackend::builder(inner, key())
                .encrypt_names(encrypted)
                .build()
                .await
                .unwrap();
            let mut expected = Vec::new();
            for dir in ["dir", "dir\\sub"] {
                let (handle, _) = backend
                    .open(&path(dir), dir_opts(OpenIntent::Create))
                    .await
                    .unwrap();
                expected.push(handle.stat().await.unwrap().file_index);
                handle.close().await.unwrap();
            }
            let missing = backend.resolve_path(&path("dir\\sub\\file")).await.unwrap();
            assert_eq!(missing.ancestors, expected);
            assert_eq!(missing.entry_index, 0);
            let name = if encrypted { "DIR\\SUB" } else { "dir\\sub" };
            let dir = backend.resolve_path(&path(name)).await.unwrap();
            assert_eq!(dir.ancestors, expected[..1]);
            assert_eq!(dir.entry_index, expected[1]);
            assert!(dir.is_directory);
            assert_eq!(dir.canonical, None);
        }
    }

    #[test]
    fn clones_share_one_state_whether_or_not_the_inner_backend_clones() {
        struct NotClone;
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<EncryptedBackend<NotClone>>();
        let backend = EncryptedBackend::new(NotClone, key_schedule(), names_settings());
        let clone = backend.clone();
        assert!(Arc::ptr_eq(&backend.shared, &clone.shared));
    }

    #[tokio::test]
    async fn the_name_caches_are_bounded() {
        let backend = built(&MemFsBackend::new()).await;
        let long = &backend.shared.long_names;
        for n in 0..10_001 {
            long.insert(format!("h{n}.l"), "name");
        }
        assert_eq!(long.len(), 10_000);
        assert_eq!(long.get("h0.l"), None);

        let names = &backend.shared.names;
        for key in ["a", "b"] {
            names.install_if(key.to_string(), many_names(60_000), || true);
        }
        assert_eq!(names.keys(), ["a", "b"]);
        names.install_if("big".to_string(), many_names(100_001), || true);
        assert_eq!(names.keys(), ["b", "big"]);
        assert_eq!(names.weight(), 160_001);
    }

    #[tokio::test]
    async fn debug_shows_the_settings_in_force_and_no_key() {
        let backend = built(&MemFsBackend::new()).await;
        assert_eq!(
            format!("{backend:?}"),
            "EncryptedBackend { encrypt_names: true, case_insensitive: true, \
             block_size: 65536, long_name_threshold: 255, name_cache_ttl: 30s, .. }"
        );
        let clear = build(&MemFsBackend::new(), |builder| {
            builder
                .encrypt_names(false)
                .case_insensitive(true)
                .block_size(8192)
                .name_cache_ttl(Duration::ZERO)
        })
        .await
        .unwrap();
        assert_eq!(
            format!("{clear:?}"),
            "EncryptedBackend { encrypt_names: false, case_insensitive: false, \
             block_size: 8192, long_name_threshold: 0, name_cache_ttl: 0ns, .. }"
        );
    }

    #[tokio::test]
    async fn capabilities_follow_the_settings_and_the_inner_backend() {
        let files = MemFsBackend::new();
        let inner = files.capabilities();
        assert!(!inner.case_sensitive && inner.named_streams && inner.extended_attributes);

        let backend = built(&files).await;
        let caps = backend.capabilities();
        assert!(!caps.is_read_only);
        assert!(!caps.case_sensitive, "case-insensitive names");
        assert!(!caps.named_streams);
        assert!(!caps.extended_attributes);
        assert!(!caps.block_cloning);

        let exact = build(&files, |builder| builder.case_insensitive(false))
            .await
            .unwrap();
        assert!(exact.capabilities().case_sensitive, "exact names");
    }

    #[tokio::test]
    async fn capabilities_with_names_in_the_clear_are_the_inner_backends() {
        for inner_case_sensitive in [false, true] {
            let files = MemFsBackend::new();
            let reported = BackendCapabilities {
                case_sensitive: inner_case_sensitive,
                block_cloning: true,
                ..files.capabilities()
            };
            let backend = EncryptedBackend::builder(Reporting::new(files, reported), key())
                .encrypt_names(false)
                .case_insensitive(inner_case_sensitive)
                .build()
                .await
                .unwrap();
            let caps = backend.capabilities();
            assert_eq!(
                caps.case_sensitive, inner_case_sensitive,
                "the inner backend decides"
            );
            assert!(!caps.named_streams && !caps.extended_attributes && !caps.block_cloning);
        }
    }

    #[tokio::test]
    async fn a_read_only_inner_backend_makes_a_read_only_backend() {
        let backend = EncryptedBackend::builder(read_only(&MemFsBackend::new()), key())
            .build()
            .await
            .unwrap();
        assert!(backend.capabilities().is_read_only);
    }

    #[tokio::test]
    async fn volume_info_is_the_inner_backends_with_names_of_any_client_length() {
        let volume = VolumeInfo {
            label: Some("disk".to_string()),
            serial_number: 7,
            max_name_length: 143,
            ..VolumeInfo::default()
        };
        let reported = || {
            Reporting::new(MemFsBackend::new(), BackendCapabilities::default())
                .with_volume(volume.clone())
        };

        let encrypted = EncryptedBackend::builder(reported(), key())
            .build()
            .await
            .unwrap();
        let got = encrypted.volume_info().await.unwrap();
        assert_eq!(got.max_name_length, 255);
        assert_eq!(got.label.as_deref(), Some("disk"));
        assert_eq!(got.serial_number, 7);

        let clear = EncryptedBackend::builder(reported(), key())
            .encrypt_names(false)
            .build()
            .await
            .unwrap();
        assert_eq!(clear.volume_info().await.unwrap().max_name_length, 143);
    }

    #[tokio::test]
    async fn a_stored_name_that_is_not_the_shares_cannot_be_opened_unlinked_or_renamed() {
        let files = MemFsBackend::new();
        let backend = built(&files).await;
        files.clone().with_file("f", b"abc");
        for intent in [OpenIntent::Open, OpenIntent::Truncate] {
            assert!(
                matches!(
                    backend.open(&path("f"), opts(intent)).await,
                    Err(SmbError::NotFound)
                ),
                "{intent:?}: `f` is no name of the share"
            );
        }
        assert!(matches!(
            backend.unlink(&path("f")).await,
            Err(SmbError::NotFound)
        ));
        assert!(matches!(
            backend.rename(&path("f"), &path("g"), false).await,
            Err(SmbError::NotFound)
        ));
        assert_eq!(files.contents("f").unwrap(), b"abc");
    }

    #[tokio::test]
    async fn the_root_lists_only_the_names_of_the_share_and_cannot_be_unlinked_or_renamed() {
        let files = MemFsBackend::new();
        let backend = built(&files).await;
        files.clone().with_file("f", b"abc");
        let (handle, action) = backend
            .open(&path("new"), opts(OpenIntent::Create))
            .await
            .unwrap();
        assert_eq!(action, OpenAction::Created);
        handle.close().await.unwrap();
        assert!(matches!(
            backend.unlink(&SmbPath::root()).await,
            Err(SmbError::AccessDenied)
        ));
        assert!(matches!(
            backend.rename(&SmbPath::root(), &path("g"), false).await,
            Err(SmbError::AccessDenied)
        ));
        assert!(matches!(
            backend.rename(&path("f"), &SmbPath::root(), false).await,
            Err(SmbError::AccessDenied)
        ));
        assert_eq!(files.contents("f").unwrap(), b"abc");

        let (root, action) = backend
            .open(&SmbPath::root(), dir_opts(OpenIntent::Open))
            .await
            .unwrap();
        assert_eq!(action, OpenAction::Opened);
        assert!(root.stat().await.unwrap().is_directory);
        for listed in [
            root.list_dir(None).await.unwrap(),
            root.list_dir_sized(None, true).await.unwrap(),
        ] {
            let names: Vec<_> = listed.iter().map(|entry| &entry.info.name).collect();
            assert_eq!(names, ["new"]);
        }
        assert!(!root.dir_is_empty().await.unwrap());
        root.close().await.unwrap();
        assert_eq!(files.open_handles(), 0);
    }

    #[tokio::test]
    async fn public_stream_and_copy_operations_are_unsupported() {
        let files = MemFsBackend::new();
        let backend = built(&files).await;
        files.clone().with_file("f", b"abc");
        let stream = "s".parse().unwrap();
        let (src, _) = files
            .open(&path("f"), opts(OpenIntent::Open))
            .await
            .unwrap();
        let (dst, _) = files
            .open(&path(""), dir_opts(OpenIntent::Open))
            .await
            .unwrap();
        assert!(matches!(
            backend.copy_range(&*src, 0, &*dst, 0, 3).await,
            Err(SmbError::NotSupported)
        ));
        assert!(matches!(
            backend.clone_range(&*src, 0, &*dst, 0, 3).await,
            Err(SmbError::NotSupported)
        ));
        dst.close().await.unwrap();
        assert!(matches!(
            backend
                .open_stream(src, &path("f"), &stream, opts(OpenIntent::Create))
                .await,
            Err(SmbError::NotSupported)
        ));
        assert!(matches!(
            backend.remove_stream(&path("f"), 0, &stream).await,
            Err(SmbError::NotSupported)
        ));
        assert!(matches!(
            backend
                .rename_stream(&path("f"), 0, Some(&stream), None, false)
                .await,
            Err(SmbError::NotSupported)
        ));
        assert!(matches!(
            backend
                .rename_named_stream(&path("f"), 0, &stream, &"t".parse().unwrap(), false)
                .await,
            Err(SmbError::NotSupported)
        ));
        assert_eq!(files.contents("f").unwrap(), b"abc");
        assert!(files.stream_names("f").is_empty());
    }
}
