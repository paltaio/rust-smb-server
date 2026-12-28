//! `LocalFsBackend`: a `ShareBackend` backed by a real on-disk directory.
//!
//! The share root is opened once via `Dir::open_ambient_dir` and kept as the
//! sole authority handle. All subsequent path operations are resolved
//! relative to that handle, one name at a time, so a malicious symlink or
//! `..` smuggled through `SmbPath` cannot escape the sandbox: `cap-std`
//! enforces this at every step on Unix, and `windows_dir` on Windows.
//!
//! - Blocking FS calls run on `tokio::task::spawn_blocking`.
//! - `read_only()` flips a flag that makes write-class opens reject early
//!   with `SmbError::AccessDenied`.
//! - `list_dir` applies the MS-FSA 2.1.4.4 wildcards (`*`, `?`, `<`, `>`,
//!   `"`) itself, since a `Dir` only lists raw `entries()`. Matching
//!   ignores case only where the host looks names up case-insensitively.
//!   `"*.*"` matches every name, as `"*"` does.
//! - Listings leave out names a client could not open again: names that are
//!   not valid UTF-8 or not valid `SmbPath` components.
//! - Name lookups are case-sensitive or not as the host filesystem reports
//!   for the share root.
//! - On Windows, directory handles share delete access, so a client can
//!   rename or delete a directory it or another client has open.

#[cfg(unix)]
use std::fs::File as LocalFile;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::task::spawn_blocking;
use tracing::debug;

use crate::backend::{
    BackendCapabilities, DirEntry as SmbDirEntry, FileInfo, FileTimes, Handle, OpenAction,
    OpenIntent, OpenOptions, PathResolution, RenameOutcome, ShareBackend,
};
use crate::error::{SmbError, SmbResult};
use crate::path::SmbPath;
#[cfg(not(target_os = "macos"))]
use crate::path::same_path;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::stream::StreamName;
use crate::utils::{FILETIME_OFFSET, system_time_to_filetime};

#[cfg(windows)]
use super::dir::File as LocalFile;
use super::dir::{Dir, Metadata, OpenOptions as DirOpenOptions, ambient_authority};
use super::volume;
use crate::backend::VolumeInfo;
use crate::path::is_valid_component;
use crate::wildcard::Pattern;

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// Local-filesystem backend, sandboxed at a single root directory.
///
/// Handles set access and write times on every host. The creation time is
/// set on Windows and macOS; other hosts have no call that sets it, so a
/// requested creation time is ignored there and the other times still apply.
/// The host keeps the change time.
///
/// On Unix, FIFOs, sockets and device nodes are listed, and an open of one,
/// or of a symlink to one, fails with STATUS_IO_REPARSE_TAG_NOT_HANDLED.
/// On Linux, an open that conflicts with a file lease (`F_SETLEASE`) fails
/// with STATUS_SHARING_VIOLATION instead of waiting; the kernel starts
/// breaking the lease, so a retry succeeds once the holder releases it.
///
/// On Linux, the backend reports [`BackendCapabilities::block_cloning`] when
/// the filesystem of the share root clones ranges between files, as Btrfs and
/// XFS with reflinks do. It asks the kernel once, when it is made, with two
/// temporary files that have no name in the share root, so a share root the
/// server cannot create files in, or one on a filesystem without unnamed
/// temporary files, reports none. A read-only backend reports none.
///
/// On Windows, it reports `block_cloning` when the volume of the share root
/// reports FILE_SUPPORTS_BLOCK_REFCOUNTING, which ReFS does. A clone of a
/// sparse file makes the target sparse first.
///
/// On Linux, a file's or directory's named streams are its extended
/// attributes named `user.DosStream.<name>:$DATA`, each holding the
/// stream's data followed by one NUL byte. A share moves between this
/// server and Samba's `vfs_streams_xattr` with its streams. Of attributes
/// whose names differ only in case, the one that sorts first in byte order
/// is the stream; removing or replacing the stream removes them all.
///
/// A stream that outgrows its extended attribute, past 65535 bytes or past
/// the room the filesystem gives a file's extended attributes (one block
/// for all of them on ext4), moves to the stream store. A new or renamed
/// stream also goes there if its attribute name would exceed Linux's
/// 65536-byte list limit, including room for the store record. A stream
/// cut to zero returns to an attribute if it fits. The store is the directory
/// `.smb-streams` in the share root, mode 0700, or the one
/// [`LocalFsBackend::stream_store`] names, made with the first request to a
/// writable share. Clients cannot open, list or rename into it under any
/// name, and cannot create its name in the share root; with a store, paths
/// are looked up one name at a time from the share root, each directory
/// opened from the one before. The store has a directory per file, named by
/// a random id that the file keeps in the extended attribute
/// `user.smb-server.streams` (its record) with its identity, so its streams
/// follow it through renames and hard links. A file that carries another
/// file's record, as a copy with its extended attributes does, sees
/// changes to the original's stored streams until the copy gets its own
/// entry. This happens when the copy changes a stored stream or a sweep
/// finds both files and copies the streams. The identity is the file
/// handle where available, else the inode number and birth time. On
/// filesystems whose inode numbers or handles change, such as some FUSE
/// filesystems, every file looks like a copy and copies its streams once
/// more each time. A record of another store is left alone, and that
/// file's streams stay in extended attributes. Removed files leave their
/// streams in the store until
/// [`LocalFsBackend::sweep_streams`] removes them. A stream whose name
/// takes more than 126 bytes in UTF-8 cannot move to the store, and a
/// write past what its extended attribute holds fails with
/// STATUS_DISK_FULL, as does a new stream on a file with 4096. A rename
/// between the default stream and a named one copies at most 64 MiB where
/// the filesystem cannot clone the data.
///
/// Whether the share has named streams is decided once, by probing the
/// share root for user extended attributes. Below the root, a mount
/// without them lists no streams, and a stream request there fails with
/// STATUS_ACCESS_DENIED.
///
/// On macOS, a file's or directory's named streams are its extended
/// attributes, and the host's Finder shows the tags, comments, labels and
/// icons clients set. `AFP_AfpInfo` is `com.apple.FinderInfo`, in the
/// 60-byte AfpInfo layout around its 32 bytes: a write must be those 60
/// bytes at offset 0, starting with `AFP\0`, or it fails with
/// STATUS_INVALID_PARAMETER, and Finder info of all zeros, a cut to zero
/// or an overwrite removes the attribute. An `AFP_AfpInfo` stream without
/// the attribute reads as AfpInfo with Finder info of all zeros and is not
/// listed; a client can create it, and the first write stores it.
/// `AFP_Resource` is `com.apple.ResourceFork`, which holds no empty fork:
/// an `AFP_Resource` stream exists once it has data. Directories have no
/// resource fork. Any other stream is the attribute of the same name, with
/// the characters macOS clients send as U+F001 to U+F029 mapped back, so
/// `com.apple.metadata\u{F022}_kMDItemUserTags` is the attribute
/// `com.apple.metadata:_kMDItemUserTags`, and attributes list under those
/// names. A stream name holds such characters only that way: `a*b` is an
/// invalid name, and `a\u{F021}b` names the attribute `a*b`. Attribute
/// names no stream name leads to, and `com.apple.FinderInfo` and
/// `com.apple.ResourceFork` spelled in another case, are left out; a
/// stream name that maps to one of them, or to more than 127 bytes, is
/// invalid. Attributes whose names differ only in case are one stream, as
/// on Linux. A write or size change that would leave `AFP_Resource` larger
/// than 16 MiB, or another stream larger than 1 MiB, fails with
/// STATUS_DISK_FULL, as does a rename that moves more than the target
/// holds, and a read of a stream other than those two that the host made
/// larger than 1 MiB fails with STATUS_ACCESS_DENIED. Reads of a resource
/// fork stop at 4 GiB. An overwrite or supersede of a file removes every
/// attribute it lists as a stream, `com.apple.quarantine` and others the
/// host set included. A share on a volume that keeps extended attributes
/// only in `._` files, such as FAT or exFAT, has no named streams.
///
/// On Windows, a file's or directory's named streams are its NTFS
/// alternate data streams, under the names clients send, each opened
/// relative to a handle of its file inside the share without following
/// reparse points. NTFS compares stream names by the uppercase form of
/// each character and keeps the spelling a stream was made with; names
/// that differ only in a character without a one-character uppercase form,
/// such as U+00DF and U+1E9E, are two streams to NTFS and one to the
/// server's share modes and locks, while U+03C2 and U+03C3 are one stream
/// to NTFS and two to the server. A file lists at most 4096 named streams,
/// and a new stream past that fails with STATUS_DISK_FULL. Whether the
/// share has named streams is decided once, from the volume of the share
/// root: FAT and exFAT volumes have none. ReFS cannot rename streams: a
/// stream rename there fails with STATUS_INVALID_PARAMETER, and a stream
/// larger than the volume holds fails with STATUS_DISK_FULL.
///
/// On Linux, a file's or directory's extended attributes are its extended
/// attributes named `user.<name>`, the layout Samba uses, when the
/// filesystem of the share root stores user extended attributes. Names
/// compare without regard to ASCII case: a set or a removal acts on the
/// attribute as the host spells it, and a new one keeps the client's
/// spelling. Of attributes whose names differ only in case, the one that
/// sorts first in byte order is listed, and a set or removal of the name
/// replaces or removes them all. Names longer than 250 bytes fail with
/// STATUS_INVALID_EA_NAME. These host attributes are hidden, and a set of
/// one of their names fails with STATUS_ACCESS_DENIED, in any case: names
/// clients cannot send, `user.DosStream.*`, `user.smb-server.*`, and
/// Samba's `user.DOSATTRIB`, `user.SAMBA_PAI`, `user.SAMBA_STREAMS`,
/// `user.SmbReparse` and `user.org.netatalk.Metadata`. FILE_NEED_EA is not
/// kept. A set that does not fit, past the room the filesystem gives a
/// file's extended attributes (one block for all of them on ext4), fails
/// with STATUS_EA_TOO_LARGE and changes nothing. A new name that leaves
/// too little room in the list for the stream record or exceeds the list
/// limit fails with STATUS_DISK_FULL. A set on a read-only file fails with
/// STATUS_ACCESS_DENIED unless the server may write the file whatever its mode.
///
/// On Windows, a share root may be a UNC path or a mapped drive. A lookup
/// holds each directory on its way open without delete sharing until it
/// ends, so the server's account needs traverse rights on the share's
/// directories, and a rename or delete of a directory a lookup is passing
/// through fails with STATUS_SHARING_VIOLATION.
///
/// On Windows, another program holding a file open can prevent a directory
/// rename. [`ShareBackend::rename`] returns [`SmbError::AccessDenied`] on
/// refusal. SET_INFO retries the Windows rename for up to one second,
/// releasing the share lock between attempts.
///
/// On Windows, where the share root is on another machine, the SMB client
/// of Windows can store a new name in the case another program uses to
/// open it at the same moment, as a virus scanner does, and can drop a
/// rename that changes only the case of a name. So after each create and
/// rename of a file, a directory or a named stream there, the backend
/// reads back the name the server stored. A name stored in another
/// spelling is renamed to `~smb-<32 hex digits>` in its directory, or among
/// the streams of its file, then to the name asked for. In between, the
/// entry lists under the temporary name and an open of its name can miss
/// it; if the server stops then, the entry stays under the temporary name
/// in its directory, where nothing removes it. A case-only rename that
/// cannot be corrected fails and leaves the name as it was. A create whose
/// entry another program holds open without sharing delete access
/// succeeds under the spelling the server stored, with a warning logged. A
/// create whose name another client takes during the correction fails
/// with STATUS_SHARING_VIOLATION, and the entry it made is deleted.
///
/// On Windows, where the volume of the share root refuses POSIX deletes,
/// as an SMB share does, a delete moves the entry into the hidden directory
/// `.smb-deleted` in the share root and marks it to be deleted when its
/// last handle closes, so its name is free at once; the file system
/// removes it at that close. The first delete that needs `.smb-deleted`
/// makes it, and the backend keeps it open from then on and deletes what
/// earlier runs left in it, except a directory that still has entries,
/// which stays with a warning logged. If something else has that name,
/// deleted names stay until their last handle closes. A read-only backend
/// never makes it. On every Windows volume, clients cannot open, list or
/// rename into `.smb-deleted` under any spelling, and cannot create its
/// name in the share root.
///
/// On Windows, extended attributes are the NTFS ones, on volumes that
/// store them; NTFS keeps the letters a-z of their names in uppercase.
/// macOS hosts have none: every extended attribute there is a named
/// stream.
pub struct LocalFsBackend {
    root: Arc<Dir>,
    /// Device of the share root; see `file_index`.
    root_dev: Option<u64>,
    read_only: bool,
    /// Case rule of name lookups in the share root.
    case_sensitive: bool,
    /// The share root's filesystem stores extended attributes.
    eas: bool,
    /// The share root's filesystem clones ranges between files.
    block_cloning: bool,
    /// Watches directories for changes made outside the server.
    #[cfg(target_os = "linux")]
    hub: Option<Arc<super::inotify::Hub>>,
    /// The named streams open through the backend; `None` when the share
    /// has none.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    streams: Option<Arc<super::open_streams::OpenStreams>>,
    /// The named streams of the share root's volume; `None` when it has
    /// none.
    #[cfg(windows)]
    volume: Option<super::windows_streams::Volume>,
    /// Where streams too large for an extended attribute go; `None` when
    /// the share has no named streams.
    #[cfg(target_os = "linux")]
    store: Option<Arc<super::streams::Store>>,
    /// Where deleted entries go on a volume without POSIX deletes.
    #[cfg(windows)]
    trash: Arc<super::windows_trash::Trash>,
    /// Runs between lookup and the operation on the entry.
    #[cfg(test)]
    after_locate: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(all(test, unix, feature = "encryption"))]
    sync_target: Option<Arc<dyn Fn(LocalFile) -> LocalFile + Send + Sync>>,
}

impl LocalFsBackend {
    /// Open `path` as the share root. Errors if the path does not exist or is
    /// not a directory.
    pub fn new(path: impl AsRef<Path>) -> io::Result<Self> {
        let dir = Dir::open_ambient_dir(path, ambient_authority())?;
        let root_key = file_key(&dir.dir_metadata()?);
        let root_dev = root_key.map(|(dev, _)| dev);
        let case_sensitive = volume::is_case_sensitive(&dir);
        #[cfg(windows)]
        let dir = dir.reserve(super::windows_trash::TRASH_NAME, case_sensitive);
        let root = Arc::new(dir);
        #[cfg(target_os = "linux")]
        let streams = super::streams::supported(&root)?.then(|| {
            // Overlapping shares must hold the same inode lock from the
            // attribute list size check through the write or rollback.
            static OPEN: std::sync::LazyLock<Arc<OpenStreamsOf>> =
                std::sync::LazyLock::new(Arc::default);
            Arc::clone(&OPEN)
        });
        #[cfg(target_os = "macos")]
        let streams = super::macos_streams::supported(&root).then(Arc::default);
        #[cfg(windows)]
        let volume = super::windows_streams::volume(&root);
        #[cfg(target_os = "linux")]
        let eas = streams.is_some();
        #[cfg(windows)]
        let eas = super::windows_eas::supported(&root);
        #[cfg(not(any(target_os = "linux", windows)))]
        let eas = false;
        #[cfg(target_os = "linux")]
        let block_cloning = super::reflink::supported(&root);
        #[cfg(windows)]
        let block_cloning = super::windows_clone::supported(&root);
        #[cfg(not(any(target_os = "linux", windows)))]
        let block_cloning = false;
        #[cfg(target_os = "linux")]
        let store = streams
            .is_some()
            .then(|| super::streams::Store::in_share(Arc::clone(&root)))
            .transpose()?
            .map(Arc::new);
        Ok(Self {
            root,
            root_dev,
            read_only: false,
            case_sensitive,
            eas,
            block_cloning,
            #[cfg(target_os = "linux")]
            hub: Some(Arc::default()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            streams,
            #[cfg(windows)]
            volume,
            #[cfg(target_os = "linux")]
            store,
            #[cfg(windows)]
            trash: Arc::new(super::windows_trash::Trash::new(root_key, case_sensitive)),
            #[cfg(test)]
            after_locate: None,
            #[cfg(all(test, unix, feature = "encryption"))]
            sync_target: None,
        })
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
    pub(crate) fn after_locate(self, f: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            after_locate: Some(Arc::new(f)),
            ..self
        }
    }

    #[cfg(all(test, unix, feature = "encryption"))]
    pub(crate) fn with_sync_target(
        mut self,
        f: impl Fn(LocalFile) -> LocalFile + Send + Sync + 'static,
    ) -> Self {
        self.sync_target = Some(Arc::new(f));
        self
    }

    /// Makes the backend delete as on a volume that refuses POSIX deletes.
    #[cfg(all(test, windows))]
    pub(crate) fn without_posix_delete(self) -> Self {
        self.trash.refuse_posix();
        self
    }

    /// Makes `hook` run before each rename on a remote root, as
    /// [`RenameHook`](super::windows_dir::RenameHook) says.
    #[cfg(all(test, windows))]
    pub(crate) fn before_rename(self, hook: super::windows_dir::RenameHook) -> Self {
        self.root.volume().before_rename(hook);
        self
    }

    /// How many names stored in another spelling the backend has corrected.
    #[cfg(all(test, windows))]
    pub(crate) fn corrections(&self) -> usize {
        self.root.volume().corrections()
    }

    #[cfg(all(test, windows))]
    pub(super) fn root_volume(&self) -> &super::windows_dir::RootVolume {
        self.root.volume()
    }

    /// Mark the backend as read-only. All write-class opens and writes return
    /// an access-denied SMB error.
    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// Report changes made to the share's directories outside the server,
    /// by other programs on the host or through other shares, to clients
    /// that watch them. On Linux only, through inotify: only the entries
    /// directly in a watched directory are seen. The parent of each watched
    /// directory, the share root's parent included, is watched too, to see
    /// the directory deleted. The backend holds at most 4096 kernel
    /// watches; a directory past that, or one the kernel will not watch,
    /// past `fs.inotify.max_user_watches` or `fs.inotify.max_user_instances`
    /// or without `/proc`, gets only the changes made through the server,
    /// with a warning logged once. On by default.
    #[must_use]
    pub fn watch_host_changes(self, enabled: bool) -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                hub: enabled.then(Arc::default),
                ..self
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = enabled;
            self
        }
    }

    /// Keep the named streams that do not fit in an extended attribute in
    /// the directory `path` instead of `.smb-streams` in the share root.
    /// The directory must exist, lie outside the share, belong to the
    /// server's user and give no access to group or others. Space taken
    /// there does not count against the share's filesystem or its quotas
    /// when it is on another filesystem. Backends that name the same
    /// directory share it, and [`LocalFsBackend::sweep_streams`] on one of
    /// them removes what none of its own files refers to, so each needs
    /// its own directory unless their shares are swept together. Linux
    /// only; elsewhere the directory is opened and not used.
    pub fn stream_store(self, path: impl AsRef<Path>) -> io::Result<Self> {
        let dir = Dir::open_ambient_dir(path, ambient_authority())?;
        #[cfg(target_os = "linux")]
        {
            let store = self
                .streams
                .as_ref()
                .map(|_| super::streams::Store::at(dir, &self.root).map(Arc::new))
                .transpose()?;
            Ok(Self { store, ..self })
        }
        #[cfg(not(target_os = "linux"))]
        {
            drop(dir);
            Ok(self)
        }
    }

    /// Remove what the stream store keeps for files that are gone: files
    /// deleted, through the server or on the host, or replaced without
    /// their extended attributes. Returns how many files' streams went.
    ///
    /// When the walk finds both a file and a copy with the same record,
    /// the sweep gives the copy its own entry with the current streams.
    /// If copying fails, the sweep logs a warning and leaves the entry shared.
    ///
    /// An entry of the store goes once two sweeps in a row found no file
    /// referring to it and no request used it in between, so a file moved
    /// while one sweep walked the share keeps its streams; space a deleted
    /// file took comes back after the second sweep. The walk reads an
    /// extended attribute of every file and directory of the share.
    /// Sweeps of the same store run in sequence. Stream requests can run
    /// during the walk but wait for the pass over the store, a pause that
    /// grows with the number of entries and with the size of those it
    /// copies or removes. Any `user.smb-server.streams` attribute keeps
    /// the entry it names. If the walk cannot read a file or directory,
    /// the sweep fails before removing anything. An error during cleanup
    /// leaves the remaining entries in place. The sweep runs only on Linux.
    pub async fn sweep_streams(&self) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let Some(store) = self.store.clone() else {
                return Ok(0);
            };
            if self.read_only {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let root = Arc::clone(&self.root);
            spawn_blocking(move || store.sweep(&root))
                .await
                .map_err(join_to_io)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(0)
        }
    }

    /// True if `path` is the name the stream store takes in the share
    /// root, or on Windows the directory deleted entries go to, which no
    /// client may make.
    fn reserves(&self, path: &SmbPath) -> bool {
        #[cfg(target_os = "linux")]
        let hidden = self.store.as_ref().and_then(|store| store.hidden_name());
        #[cfg(windows)]
        let hidden = Some(super::windows_trash::TRASH_NAME);
        #[cfg(not(any(target_os = "linux", windows)))]
        let hidden: Option<&str> = None;
        hidden.is_some_and(
            |hidden| matches!(path.components(), [name] if is_hidden(name, hidden, self.case_sensitive)),
        )
    }

    /// Makes the stream store of a writable share, so it exists before a
    /// client could take its name.
    async fn prepare_store(&self) {
        #[cfg(target_os = "linux")]
        if !self.read_only
            && let Some(store) = self.store.clone()
            && !store.prepared()
        {
            let _ = spawn_blocking(move || store.prepare()).await;
        }
    }

    async fn unlink_checked(
        &self,
        path: &SmbPath,
        expected_index: u64,
        expect_symlink: Option<bool>,
    ) -> SmbResult<()> {
        let located = self.locate_for_unlink(path).await?;
        let Located {
            base: root, rel, ..
        } = located;
        let root_dev = self.root_dev;
        #[cfg(windows)]
        let trash = Arc::clone(&self.trash);

        #[cfg(all(test, windows))]
        let after_locate = self.after_locate.clone();
        let result = spawn_blocking(move || -> io::Result<_> {
            // Pick the call from the entry itself: the error `remove_file`
            // returns for a directory differs between hosts. Neither call
            // follows a final symlink, so a link is removed as a link.
            let metadata = root.symlink_metadata(&rel)?;
            let entry_key = file_key(&metadata);
            let symlink = metadata.file_type().is_symlink();
            if expect_symlink.is_some_and(|expected| expected != symlink) {
                return Err(io::ErrorKind::NotFound.into());
            }
            if expected_index != 0 && file_index(root_dev, entry_key) != expected_index {
                // Only a caller without entry metadata can supply the referent's ID.
                if !symlink || expect_symlink.is_some() {
                    return Err(io::ErrorKind::NotFound.into());
                }
                #[cfg(unix)]
                return Ok(Some((root, rel, entry_key)));
                #[cfg(windows)]
                {
                    let target = root.metadata(&rel).map_err(|_| io::ErrorKind::NotFound)?;
                    if target.file_type().is_symlink()
                        || file_index(root_dev, file_key(&target)) != expected_index
                        || file_key(&root.symlink_metadata(&rel)?) != entry_key
                    {
                        return Err(io::ErrorKind::NotFound.into());
                    }
                }
            }
            let is_dir = is_dir_entry(&metadata);
            #[cfg(windows)]
            {
                #[cfg(test)]
                if let Some(f) = after_locate {
                    f();
                }
                trash.remove_checked(&root, &rel, is_dir, entry_key)
            }
            #[cfg(unix)]
            {
                if is_dir {
                    root.remove_dir(&rel)
                } else {
                    root.remove_file(&rel)
                }?;
                Ok(None)
            }
        })
        .await
        .map_err(join_to_io)
        .map_err(io_to_smb)?
        .map_err(io_to_smb);

        #[cfg(windows)]
        {
            result
        }
        #[cfg(unix)]
        {
            let Some((parent, name, link_key)) = result? else {
                return Ok(());
            };
            // An open reports the target's index. Resolve from the share root
            // since a relative link can lead above its parent.
            let target = self
                .locate_again(path, true)
                .await
                .map_err(|_| SmbError::NotFound)?;
            spawn_blocking(move || -> io::Result<()> {
                let metadata = if target.checked {
                    target.base.symlink_metadata(&target.rel)
                } else {
                    target.base.metadata(&target.rel)
                };
                let metadata = metadata.map_err(|_| io::ErrorKind::NotFound)?;
                if metadata.file_type().is_symlink()
                    || file_index(root_dev, file_key(&metadata)) != expected_index
                    || file_key(&parent.symlink_metadata(&name)?) != link_key
                {
                    return Err(io::ErrorKind::NotFound.into());
                }
                parent.remove_file(&name)
            })
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
            .map_err(io_to_smb)
        }
    }

    async fn locate_for_unlink(&self, path: &SmbPath) -> SmbResult<Located> {
        if self.read_only || path.is_root() {
            return Err(SmbError::AccessDenied);
        }
        if self.reserves(path) {
            return Err(SmbError::NotFound);
        }
        self.prepare_store().await;
        let located = match self.locate_again(path, false).await {
            Ok(located) => located,
            Err(e) if is_in_store(&e) => return Err(SmbError::NotFound),
            Err(e) => return Err(io_to_smb(e)),
        };
        if located.checked && located.rel == Path::new(".") {
            return Err(SmbError::AccessDenied);
        }
        Ok(located)
    }

    /// [`LocalFsBackend::locate`], once more when a directory on the way
    /// moved during the lookup; moved again, the path is not found.
    async fn locate_again(&self, path: &SmbPath, follow_last: bool) -> io::Result<Located> {
        match self.locate(path, follow_last).await {
            Err(e) if is_changed(&e) => match self.locate(path, follow_last).await {
                Err(e) if is_changed(&e) => Err(io::ErrorKind::NotFound.into()),
                located => located,
            },
            located => located,
        }
    }

    /// Where `path` is: a directory, open, and the path in it. With a
    /// stream store, the path is resolved one name at a time from the share
    /// root, each directory on the way opened from the one before, so the
    /// result is a directory that is not the store or below it, and the
    /// last name in it; a path that leads into the store fails with
    /// [`in_store`]. A symlink as the last name is followed only with
    /// `follow_last`. Without a store, it is the share root and the whole
    /// path.
    async fn locate(&self, path: &SmbPath, follow_last: bool) -> io::Result<Located> {
        #[cfg(target_os = "linux")]
        if let Some(store) = self.store.clone() {
            let root = Arc::clone(&self.root);
            let rel = to_rel_path(path);
            return spawn_blocking(move || resolve(&root, &rel, Some(&store), follow_last, None))
                .await
                .map_err(join_to_io)?;
        }
        let _ = follow_last;
        Ok(Located {
            base: Arc::clone(&self.root),
            rel: to_rel_path(path),
            checked: false,
        })
    }
}

/// A path below the share root, as [`LocalFsBackend::locate`] found it.
#[derive(Clone)]
struct Located {
    /// The directory the path is in.
    base: Arc<Dir>,
    /// The path in `base`: one name, or `.` for `base` itself, when
    /// `checked`.
    rel: PathBuf,
    /// `base` was reached one name at a time, and none of it is the
    /// stream store.
    checked: bool,
}

impl Located {
    /// Fails unless the object `opened` is the one the last name of a
    /// checked path names now, without following a symlink: the name was
    /// swapped since it was resolved.
    #[cfg(target_os = "linux")]
    fn verify(&self, opened: &impl std::os::fd::AsFd) -> io::Result<()> {
        if self.checked && self.rel != Path::new(".") {
            let named = rustix::fs::statat(
                &*self.base,
                &self.rel,
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )?;
            let opened = rustix::fs::fstat(opened)?;
            if (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino) {
                return Err(changed());
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn verify<T>(&self, _opened: &T) -> io::Result<()> {
        Ok(())
    }
}

/// The error for a path that leads into the stream store.
#[cfg(target_os = "linux")]
fn in_store() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, InStore)
}

/// What [`special_file`] carries.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Debug)]
struct Special;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl std::fmt::Display for Special {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a regular file or directory")
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl std::error::Error for Special {}

/// The error for an open of a FIFO, a socket or a device node, or on
/// Windows of an unsupported reparse point, which
/// [`io_to_smb`] makes [`SmbError::SpecialFile`].
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(super) fn special_file() -> io::Error {
    io::Error::other(Special)
}

/// The error for a name that changed between its lookup and its open.
fn changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "a name changed while it was looked up",
    )
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct InStore;

#[cfg(target_os = "linux")]
impl std::fmt::Display for InStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the path leads into the stream store")
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for InStore {}

/// True if `e` says a path leads into the stream store.
fn is_in_store(e: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        e.kind() == io::ErrorKind::NotFound
            && e.get_ref().is_some_and(|inner| inner.is::<InStore>())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = e;
        false
    }
}

/// True if `e` says a name changed between its lookup and its open.
fn is_changed(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Interrupted
}

pub(super) struct LinkWalk {
    pub(super) path: PathBuf,
    pub(super) result: PathResolution,
    pub(super) root_dev: Option<u64>,
}

#[cfg(any(target_os = "linux", windows))]
impl LinkWalk {
    pub(super) fn follow_link(&mut self, id: u64, remaining: usize) {
        self.result.traversed_symlinks.push((id, remaining));
        self.result
            .visible_ancestors
            .get_or_insert_with(|| self.result.ancestors.clone());
    }

    // Components inserted by a symlink precede the remaining client components.
    pub(super) fn record_parent(&mut self, depth: usize, remaining: usize) {
        if let Some(visible) = &mut self.result.visible_ancestors
            && visible.len() + remaining + 1 == depth
        {
            visible.push(self.result.ancestors.last().copied().unwrap_or(0));
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl LinkWalk {
    pub(super) fn record(&mut self, md: &Metadata) {
        self.result.entry_index = file_index(self.root_dev, file_key(md));
        self.result.is_symlink = md.file_type().is_symlink();
        self.result.is_directory = md.is_dir();
        self.result.read_only = (cfg!(windows) || !md.is_dir()) && md.permissions().readonly();
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn walk_parent(root: &Dir, rel: &Path, walk: &mut LinkWalk) -> io::Result<()> {
    let parent = rel
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = root.canonicalize(parent)?;
    if resolved != parent && parent != Path::new(".") {
        let mut prefix = PathBuf::new();
        let count = rel.iter().count();
        for (at, name) in parent.iter().enumerate() {
            prefix.push(name);
            let md = root.symlink_metadata(&prefix)?;
            let target = if md.file_type().is_symlink() {
                let id = file_index(walk.root_dev, file_key(&md));
                walk.result.traversed_symlinks.push((id, count - at - 1));
                root.metadata(&prefix)?
            } else {
                md
            };
            walk.result
                .visible_ancestors
                .get_or_insert_default()
                .push(file_index(walk.root_dev, file_key(&target)));
        }
    }
    let mut dir = root.try_clone()?;
    for name in resolved.iter().filter(|name| *name != ".") {
        dir = dir.open_dir(name)?;
        let key = file_key(&dir.dir_metadata()?);
        walk.result.ancestors.push(file_index(walk.root_dev, key));
        walk.path.push(name);
    }
    let name = rel.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    match dir.symlink_metadata(name) {
        Ok(metadata) => {
            walk.record(&metadata);
            #[cfg(target_os = "macos")]
            {
                walk.path.push(stored_link_name(&dir, &metadata, name)?);
                return Ok(());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    walk.path.push(name);
    Ok(())
}

/// Resolves `rel` below `root` one name at a time, as
/// [`LocalFsBackend::locate`] says. Symlinks are followed as the share
/// follows them: relative ones within the share, absolute ones not at all;
/// with `follow_last` unset, a symlink as the last name is the result
/// itself. Only the directory reached so far is held open; a `..` opens
/// its parent again and checks it is the one it came through.
#[cfg(target_os = "linux")]
fn resolve(
    root: &Arc<Dir>,
    rel: &Path,
    store: Option<&super::streams::Store>,
    follow_last: bool,
    trace: Option<&mut LinkWalk>,
) -> io::Result<Located> {
    resolve_from(
        root,
        root,
        rel,
        store.map(|s| s.key()).transpose()?.flatten(),
        store.and_then(|s| s.hidden_name()),
        follow_last,
        trace,
    )
}

#[cfg(target_os = "linux")]
fn resolve_from(
    root: &Arc<Dir>,
    start: &Arc<Dir>,
    rel: &Path,
    store: Option<(u64, u64)>,
    store_name: Option<&str>,
    follow_last: bool,
    mut trace: Option<&mut LinkWalk>,
) -> io::Result<Located> {
    use std::collections::VecDeque;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Component;

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};

    let escape = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "a symlink leads outside the share",
        )
    };
    let key = |fd: &dyn std::os::fd::AsFd| -> io::Result<(u64, u64)> {
        let st = rustix::fs::fstat(fd.as_fd())?;
        Ok((st.st_dev, st.st_ino))
    };
    let dir_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut top = Arc::clone(start);
    let root_key = key(&**root)?;
    let mut keys = vec![root_key];
    // A held directory can move between listings. Rebuild its ancestry
    // from the handle, then check each parent again when following "..".
    if !Arc::ptr_eq(start, root) {
        let mut dir = Arc::clone(start);
        let mut at = key(&*dir)?;
        while at != root_key {
            if Some(at) == store {
                return Err(in_store());
            }
            let parent = rustix::fs::openat(&*dir, "..", dir_flags, Mode::empty())?;
            let up = key(&parent)?;
            if up == at || keys.len() >= libc::PATH_MAX as usize {
                return Err(escape());
            }
            keys.push(at);
            dir = Arc::new(Dir::from_std_file(parent.into()));
            at = up;
        }
        keys[1..].reverse();
    }
    let mut pending: VecDeque<OsString> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut links = 0;
    let depth = pending.len().saturating_sub(1);
    while let Some(name) = pending.pop_front() {
        if let Some(walk) = &mut trace {
            walk.record_parent(depth, pending.len());
        }
        if name == ".." {
            if keys.len() == 1 {
                return Err(escape());
            }
            #[cfg(test)]
            if let Some(f) = lock_hook().as_ref() {
                f();
            }
            let parent = rustix::fs::openat(&*top, "..", dir_flags, Mode::empty())?;
            keys.pop();
            if let Some(walk) = &mut trace {
                walk.path.pop();
                walk.result.ancestors.pop();
            }
            if Some(&key(&parent)?) != keys.last() {
                return Err(changed());
            }
            top = Arc::new(Dir::from_std_file(std::fs::File::from(parent)));
            continue;
        }
        if name == "." {
            continue;
        }
        if keys.len() == 1
            && let Some(reserved) = store_name
            && let Some(name) = name.to_str()
            && name.eq_ignore_ascii_case(reserved)
            && (name == reserved || !volume::is_case_sensitive(root))
        {
            return Err(in_store());
        }
        let st = match rustix::fs::statat(&*top, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Some(st),
            Err(rustix::io::Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        let is_link = st
            .as_ref()
            .is_some_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink);
        match st {
            Some(st) if is_link && (follow_last || !pending.is_empty()) => {
                if let Some(walk) = &mut trace {
                    let id = file_index(walk.root_dev, Some((st.st_dev, st.st_ino)));
                    walk.follow_link(id, pending.len());
                }
                links += 1;
                if links > 40 {
                    return Err(rustix::io::Errno::LOOP.into());
                }
                let target = rustix::fs::readlinkat(&*top, &name, Vec::new())?;
                let target = Path::new(OsStr::from_bytes(target.as_bytes()));
                for c in target.components().rev() {
                    match c {
                        Component::Normal(n) => pending.push_front(n.to_os_string()),
                        Component::ParentDir => pending.push_front("..".into()),
                        Component::CurDir => {}
                        Component::RootDir | Component::Prefix(_) => return Err(escape()),
                    }
                }
            }
            Some(st) if Some((st.st_dev, st.st_ino)) == store => return Err(in_store()),
            _ if pending.is_empty() => {
                if let (Some(walk), Some(st)) = (trace, st) {
                    let directory = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
                    walk.result.entry_index =
                        file_index(walk.root_dev, Some((st.st_dev, st.st_ino)));
                    walk.result.is_symlink = is_link;
                    walk.result.is_directory = directory;
                    walk.result.read_only = !directory && st.st_mode & 0o222 == 0;
                }
                return Ok(Located {
                    base: top,
                    rel: PathBuf::from(name),
                    checked: true,
                });
            }
            None => return Err(io::ErrorKind::NotFound.into()),
            Some(_) => {
                let fd = rustix::fs::openat(&*top, &name, dir_flags, Mode::empty())?;
                let at = key(&fd)?;
                if Some(at) == store {
                    return Err(in_store());
                }
                if let Some(walk) = &mut trace {
                    walk.path.push(&name);
                    walk.result
                        .ancestors
                        .push(file_index(walk.root_dev, Some(at)));
                }
                keys.push(at);
                top = Arc::new(Dir::from_std_file(std::fs::File::from(fd)));
            }
        }
    }
    Ok(Located {
        base: top,
        rel: PathBuf::from("."),
        checked: true,
    })
}

/// Runs in [`resolve`] before it goes up a directory.
#[cfg(all(test, target_os = "linux"))]
pub(crate) static BEFORE_PARENT: std::sync::Mutex<Option<Box<dyn Fn() + Send>>> =
    std::sync::Mutex::new(None);

#[cfg(all(test, target_os = "linux"))]
fn lock_hook() -> std::sync::MutexGuard<'static, Option<Box<dyn Fn() + Send>>> {
    BEFORE_PARENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// True if `name` is `hidden` under the case rule `case_sensitive`.
pub(super) fn is_hidden(name: &str, hidden: &str, case_sensitive: bool) -> bool {
    name == hidden || (!case_sensitive && name.to_lowercase() == hidden.to_lowercase())
}

// ---------------------------------------------------------------------------
// Path translation
// ---------------------------------------------------------------------------

/// Convert a validated `SmbPath` into a relative `PathBuf` suitable for
/// `Dir` lookups.
///
/// `SmbPath` is already validated (no `..`, no forbidden chars, no doubled
/// separators), so this is purely a join. The empty `SmbPath` (root) yields
/// `PathBuf::from(".")`, which a `Dir` accepts for `metadata` etc.
pub(super) fn to_rel_path(path: &SmbPath) -> PathBuf {
    if path.is_root() {
        return PathBuf::from(".");
    }
    let mut out = PathBuf::new();
    for c in path.components() {
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

pub(super) fn io_to_smb(err: io::Error) -> SmbError {
    use io::ErrorKind::*;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if err.get_ref().is_some_and(|inner| inner.is::<Special>()) {
        return SmbError::SpecialFile;
    }
    #[cfg(windows)]
    if err
        .get_ref()
        .is_some_and(|inner| inner.is::<crate::backend::RetryRename>())
    {
        return SmbError::Io(err);
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(super::windows_dir::ERROR_SHARING_VIOLATION)
        || super::windows_dir::collided(&err).is_some()
    {
        return SmbError::Sharing;
    }
    match err.kind() {
        NotFound => SmbError::NotFound,
        PermissionDenied => SmbError::AccessDenied,
        AlreadyExists => SmbError::Exists,
        DirectoryNotEmpty => SmbError::NotEmpty,
        IsADirectory => SmbError::IsDirectory,
        NotADirectory => SmbError::NotADirectory,
        InvalidInput | InvalidFilename => SmbError::NameInvalid,
        CrossesDevices => SmbError::NotSameDevice,
        StorageFull => SmbError::DiskFull,
        QuotaExceeded => SmbError::QuotaExceeded,
        _ => SmbError::Io(err),
    }
}

/// Convert a `spawn_blocking` join error (panic or cancellation) into
/// `io::ErrorKind::Other`.
pub(super) fn join_to_io(_e: tokio::task::JoinError) -> io::Error {
    io::Error::other("blocking task panicked or was cancelled")
}

// ---------------------------------------------------------------------------
// Host-specific file access
// ---------------------------------------------------------------------------

// On Windows these also move the file cursor, which nothing here reads.

fn read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_read(file, buf, offset)
    }
}

fn write_at(file: &std::fs::File, data: &[u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_at(file, data, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_write(file, data, offset)
    }
}

/// `handle` as a handle of this backend, `None` for any other.
#[cfg(any(target_os = "linux", windows))]
fn local_handle(handle: &dyn Handle) -> Option<&LocalHandle> {
    handle.as_any()?.downcast_ref()
}

/// The files behind the handles of a copy or a clone, the source first. A
/// directory, or a destination another backend gave, is not supported; a
/// source no `LocalFsBackend` gave is on another device; a destination of a
/// read-only backend is refused.
#[cfg(any(target_os = "linux", windows))]
fn local_files(src: &dyn Handle, dst: &dyn Handle) -> SmbResult<(Arc<LocalFile>, Arc<LocalFile>)> {
    let Some(LocalHandle::File {
        file: dst,
        read_only,
        ..
    }) = local_handle(dst)
    else {
        return Err(SmbError::NotSupported);
    };
    let src = match local_handle(src) {
        Some(LocalHandle::File { file, .. }) => file,
        Some(LocalHandle::Dir { .. }) => return Err(SmbError::NotSupported),
        None => return Err(SmbError::NotSameDevice),
    };
    if *read_only {
        return Err(SmbError::AccessDenied);
    }
    Ok((Arc::clone(src), Arc::clone(dst)))
}

/// The current size of the destination if both descriptors name one file.
#[cfg(target_os = "linux")]
fn same_file_size(src: &std::fs::File, dst: &std::fs::File) -> rustix::io::Result<Option<u64>> {
    let src = rustix::fs::fstat(src)?;
    let dst = rustix::fs::fstat(dst)?;
    let same = (src.st_dev, src.st_ino) == (dst.st_dev, dst.st_ino);
    Ok(same.then_some(dst.st_size as u64))
}

/// Copies `len` bytes at `src_offset` of `src` to `dst_offset` of `dst` with
/// copy_file_range(2) until they are copied or `src` ends. Returns the
/// bytes copied and the error that ended the copy early, if any.
#[cfg(target_os = "linux")]
fn copy_file_range_loop(
    src: &std::fs::File,
    mut src_offset: u64,
    dst: &std::fs::File,
    mut dst_offset: u64,
    len: u64,
) -> (u64, Option<rustix::io::Errno>) {
    use rustix::io::Errno;

    // Filesystem range locks can conflict even for disjoint ranges of one file.
    if !matches!(same_file_size(src, dst), Ok(None)) {
        return (0, Some(Errno::OPNOTSUPP));
    }
    let mut copied = 0;
    while copied < len {
        let want = usize::try_from(len - copied).unwrap_or(usize::MAX);
        match rustix::fs::copy_file_range(
            src,
            Some(&mut src_offset),
            dst,
            Some(&mut dst_offset),
            want,
        ) {
            Ok(0) => break,
            Ok(n) => copied += n as u64,
            Err(Errno::INTR) => {}
            Err(errno) => return (copied, Some(errno)),
        }
    }
    (copied, None)
}

/// The error of a copy_file_range(2) call that copied nothing. A copy the
/// kernel cannot make between these files is left to reads and writes.
#[cfg(target_os = "linux")]
fn copy_error(errno: rustix::io::Errno) -> SmbError {
    use rustix::io::Errno;
    match errno {
        Errno::XDEV
        | Errno::OPNOTSUPP
        | Errno::NOSYS
        | Errno::INVAL
        | Errno::PERM
        | Errno::BADF => SmbError::NotSupported,
        errno => io_to_smb(errno.into()),
    }
}

/// The error of a FICLONERANGE call: EINVAL for ranges the filesystem
/// refuses, EOPNOTSUPP for a filesystem that cannot clone. Other errors,
/// EXDEV for files on two filesystems included, go through `io_to_smb`.
#[cfg(target_os = "linux")]
fn clone_error(errno: rustix::io::Errno) -> SmbError {
    use rustix::io::Errno;
    match errno {
        Errno::INVAL => SmbError::InvalidParameter,
        Errno::OPNOTSUPP => SmbError::NotSupported,
        errno => io_to_smb(errno.into()),
    }
}

/// Host identity of a file: device and inode number on Unix, volume serial
/// number and file index on Windows. `None` if `md` does not carry it.
pub(super) fn file_key(md: &Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt as _;
        Some((md.dev(), md.ino()))
    }
    #[cfg(windows)]
    {
        Some((md.volume_serial_number()?.into(), md.file_index()?))
    }
}

/// File id for a file with host identity `key`. Files on the share root's
/// device report the inode (file index on Windows). Files on other mounts
/// below the root have their device mixed into the id, so equal inodes on
/// different devices give different ids.
pub(super) fn file_index(root_dev: Option<u64>, key: Option<(u64, u64)>) -> u64 {
    let Some((dev, ino)) = key else {
        return 0;
    };
    if root_dev.is_none_or(|root| root == dev) {
        return ino;
    }
    // splitmix64 finalizer: spreads the device over all 64 bits.
    let mut x = dev;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ino ^ x ^ (x >> 31)
}

// F_GETPATH can name a sibling hard link. Ask for the name and file ID
// together in the parent directory, without following a final symlink.
#[cfg(target_os = "macos")]
fn stored_link_name(dir: &Dir, md: &Metadata, name: &std::ffi::OsStr) -> io::Result<String> {
    use cap_std::fs::MetadataExt as _;
    use std::ffi::{CStr, CString};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    #[repr(C)]
    struct Reply {
        length: u32,
        name: libc::attrreference_t,
        // Darwin packs attributes on four-byte boundaries.
        file_id: [u8; 8],
        data: [u8; libc::PATH_MAX as usize],
    }

    let name = CString::new(name.as_bytes())?;
    let mut request = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_NAME | libc::ATTR_CMN_FILEID,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    // SAFETY: The reply contains only integers and byte arrays.
    let mut reply: Reply = unsafe { std::mem::zeroed() };
    // SAFETY: The directory and NUL-terminated name live through the call.
    // The request and output buffer are disjoint and the size covers the reply.
    let result = unsafe {
        libc::getattrlistat(
            dir.as_raw_fd(),
            name.as_ptr(),
            (&raw mut request).cast(),
            (&raw mut reply).cast(),
            size_of::<Reply>(),
            libc::FSOPT_NOFOLLOW.into(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let start = std::mem::offset_of!(Reply, data);
    let len = reply.name.attr_length as usize;
    if reply.name.attr_dataoffset as usize != start - std::mem::offset_of!(Reply, name)
        || len > reply.data.len()
        || start + len > reply.length as usize
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if u64::from_ne_bytes(reply.file_id) != md.ino() {
        return Err(io::ErrorKind::NotFound.into());
    }
    CStr::from_bytes_with_nul(&reply.data[..len])
        .ok()
        .and_then(|leaf| leaf.to_str().ok())
        .filter(|leaf| !leaf.is_empty() && !leaf.contains('/') && !matches!(*leaf, "." | ".."))
        .map(str::to_owned)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(not(target_os = "macos"))]
fn same_parent(a: &Dir, from: &Path, b: &Dir, to: &Path) -> io::Result<bool> {
    let parent_key = |base: &Dir, path: &Path| -> io::Result<_> {
        let md = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => base.metadata(parent)?,
            _ => base.dir_metadata()?,
        };
        file_key(&md).ok_or(io::ErrorKind::PermissionDenied.into())
    };
    Ok(parent_key(a, from)? == parent_key(b, to)?)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn same_link_name(root: &Arc<Dir>, from: &Path, to: &Path, md: &Metadata) -> io::Result<bool> {
    let (dir, leaf) = parent_and_name(root, from)?;
    let target = to.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    if leaf == target {
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    if volume::name_lookup(&dir) == volume::NameLookup::Exact {
        return Ok(false);
    }
    Ok(!distinct_links(&dir, leaf, target, md)?)
}

// A folded or normalized lookup can reach one link under two spellings.
// Both spellings must identify a single entry before either can be removed.
#[cfg(all(unix, not(target_os = "macos")))]
fn distinct_links(
    dir: &Dir,
    from: &std::ffi::OsStr,
    to: &std::ffi::OsStr,
    md: &Metadata,
) -> io::Result<bool> {
    use cap_std::fs::MetadataExt as _;
    use unicode_normalization::UnicodeNormalization as _;

    let fold = |name: &std::ffi::OsStr| {
        name.to_str()
            .map(|s| s.nfd().flat_map(char::to_lowercase).collect::<String>())
    };
    let keys = [fold(from), fold(to)];
    let mut matches = [None, None];
    let mut ambiguous = [false; 2];
    let mut exact = [false; 2];
    for (i, entry) in dir.entries()?.enumerate() {
        let entry = entry?;
        if rustix::fs::DirEntryExt::ino(&entry) != md.ino() {
            continue;
        }
        let name = entry.file_name();
        let key = fold(&name);
        for (n, requested) in [from, to].into_iter().enumerate() {
            if name == requested {
                matches[n] = Some(i);
                exact[n] = true;
                ambiguous[n] = false;
            } else if !exact[n] && key.is_some() && key == keys[n] {
                ambiguous[n] |= matches[n].replace(i).is_some();
            }
        }
    }
    match matches {
        [Some(a), Some(b)] if !ambiguous.contains(&true) => Ok(a != b),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

// Resolve the parent through Dir to confine symlinks to the share.
#[cfg(unix)]
fn parent_and_name<'a>(
    base: &Arc<Dir>,
    path: &'a Path,
) -> io::Result<(Arc<Dir>, &'a std::ffi::OsStr)> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => Arc::new(base.open_dir(parent)?),
        _ => Arc::clone(base),
    };
    Ok((dir, name))
}

#[cfg(unix)]
fn sticky_allows_delete(euid: u32, parent_uid: u32, entry_uid: Option<u32>) -> bool {
    euid == 0 || euid == parent_uid || entry_uid.is_none_or(|uid| uid == euid)
}

#[cfg(unix)]
fn check_delete(located: Located) -> io::Result<()> {
    use rustix::fs::{Access, AtFlags, Mode, accessat, fstat, statat};
    use rustix::io::Errno;

    let (parent, name) = parent_and_name(&located.base, &located.rel)?;
    let access = Access::WRITE_OK | Access::EXEC_OK;
    match accessat(&*parent, ".", access, AtFlags::EACCESS) {
        Err(Errno::ROFS) => return Err(io::ErrorKind::PermissionDenied.into()),
        result => result?,
    }
    let dir = fstat(&*parent)?;
    if Mode::from_raw_mode(dir.st_mode).contains(Mode::SVTX) {
        let euid = rustix::process::geteuid().as_raw();
        let owner = match statat(&*parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(entry) => Some(entry.st_uid),
            Err(Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        if !sticky_allows_delete(euid, dir.st_uid, owner) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn rename_exclusive(
    from_dir: &Dir,
    from: &std::ffi::OsStr,
    to_dir: &Dir,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let from_c = CString::new(from.as_bytes())?;
    let to_c = CString::new(to.as_bytes())?;
    // SAFETY: Both directories and NUL-terminated names live through the call.
    let result = unsafe {
        libc::renameatx_np(
            from_dir.as_raw_fd(),
            from_c.as_ptr(),
            to_dir.as_raw_fd(),
            to_c.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOTSUP | libc::ENOSYS | libc::EINVAL) => {
            rustix::fs::renameat(from_dir, from, to_dir, to)?;
            Ok(())
        }
        _ => Err(err),
    }
}

#[cfg(target_os = "linux")]
fn rename_with_fallback(
    result: rustix::io::Result<()>,
    fallback: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    use rustix::io::Errno;
    match result {
        Err(Errno::NOSYS | Errno::INVAL) => fallback(),
        other => other.map_err(Into::into),
    }
}

// A relative link can lead above its parent. Follow it from the share
// root before deciding whether a rename would replace its own target.
fn same_symlink_target(
    share: &Arc<Dir>,
    from: &Path,
    to: &Path,
    from_key: Option<(u64, u64)>,
    to_md: &Metadata,
    #[cfg(target_os = "linux")] store: Option<&super::streams::Store>,
) -> io::Result<bool> {
    let follow = |path: &Path| -> io::Result<Metadata> {
        #[cfg(target_os = "linux")]
        if store.is_some() {
            let at = resolve(share, path, store, true, None)?;
            return at.base.symlink_metadata(&at.rel);
        }
        share.metadata(path)
    };
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let target_key = |path: &Path| match follow(path) {
        Ok(md) if md.file_type().is_symlink() => Err(changed()),
        Ok(md) => file_key(&md).map(Some).ok_or_else(denied),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Ok(None),
        // The confined resolvers report escapes with a custom error. OS
        // access errors leave the identity of the target unknown.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && e.get_ref().is_some() => Ok(None),
        Err(e) => Err(e),
    };
    let from_key = from_key.ok_or_else(denied)?;
    let to_key = file_key(to_md).ok_or_else(denied)?;
    let Some(source) = target_key(from)? else {
        return Ok(false);
    };
    if !to_md.file_type().is_symlink() {
        return Ok(to_key == source);
    }
    if target_key(to)? != Some(source) {
        return Ok(false);
    }
    // Removing the source would break a destination that traverses it.
    if !traverses_link(share, to, &[from_key])? {
        return Ok(true);
    }
    // The moved link must still reach the same file without either old name.
    let target = share.read_link(from)?;
    if target.is_absolute() {
        return Err(denied());
    }
    let moved = to.parent().ok_or_else(denied)?.join(&target);
    #[cfg(unix)]
    let moved_key = target_key(&moved).ok().flatten();
    #[cfg(windows)]
    let moved_key = share
        .moved_link_metadata(to, &target)
        .ok()
        .and_then(|md| file_key(&md));
    if moved_key != Some(source)
        || traverses_link(share, &moved, &[from_key, to_key]).map_err(|_| denied())?
    {
        return Err(denied());
    }
    Ok(false)
}

fn traverses_link(share: &Dir, rel: &Path, entries: &[(u64, u64)]) -> io::Result<bool> {
    let mut pending: std::collections::VecDeque<_> = rel.iter().map(ToOwned::to_owned).collect();
    let mut path = PathBuf::new();
    let mut links = 0;
    while let Some(name) = pending.pop_front() {
        if name == ".." {
            if !path.pop() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            continue;
        }
        path.push(name);
        let md = share.symlink_metadata(&path)?;
        if md.file_type().is_symlink() {
            if entries.contains(&file_key(&md).ok_or(io::ErrorKind::PermissionDenied)?) {
                return Ok(true);
            }
            links += 1;
            if links > 40 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let target = share.read_link(&path)?;
            if target.is_absolute() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            path.pop();
            for part in target.iter().rev() {
                pending.push_front(part.to_owned());
            }
        }
    }
    Ok(false)
}

/// Number of hard links to a file. `None` if `md` does not carry it.
pub(super) fn link_count(md: &Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt as _;
        Some(md.nlink())
    }
    #[cfg(windows)]
    {
        md.number_of_links().map(u64::from)
    }
}

/// Whether an entry, given its metadata read without following a final
/// symlink, is a directory to the host and is deleted with `remove_dir`. On
/// Unix that holds for directories only; a symlink to a directory is a plain
/// link. On Windows it holds for anything with the directory attribute,
/// which includes directory symlinks and junctions.
fn is_dir_entry(md: &Metadata) -> bool {
    #[cfg(unix)]
    {
        md.is_dir()
    }
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        md.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

/// Windows opens reparse points, entries without a file ID and files open
/// for writing. If the open fails, the directory scan still supplies metadata.
#[cfg_attr(unix, expect(unused_variables, reason = "dir is used on Windows only"))]
fn entry_metadata(dir: &Dir, entry: &super::dir::DirEntry) -> io::Result<Metadata> {
    #[cfg(unix)]
    {
        entry.metadata()
    }
    #[cfg(windows)]
    {
        let md = entry.metadata()?;
        if md.file_index().is_some() && !dir.has_writer(entry) {
            return Ok(md);
        }
        Ok(dir.symlink_metadata(entry.file_name()).unwrap_or(md))
    }
}

/// Opens the directory `rel` below `root`. On Windows the handle shares
/// delete access and has `FILE_WRITE_ATTRIBUTES` when `write_attributes` is
/// set.
#[cfg_attr(
    unix,
    expect(unused_variables, reason = "write_attributes is used on Windows only")
)]
fn open_dir_handle(
    root: &Dir,
    rel: &Path,
    write_attributes: bool,
    metadata_only: bool,
) -> io::Result<Dir> {
    #[cfg(unix)]
    {
        root.open_dir(rel)
    }
    #[cfg(windows)]
    {
        const GENERIC_READ: u32 = 0x8000_0000;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

        let mut opts = DirOpenOptions::new();
        opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        if metadata_only {
            opts.access_mode(attribute_access(write_attributes));
        } else if write_attributes {
            opts.access_mode(GENERIC_READ | FILE_WRITE_ATTRIBUTES);
        }
        root.open_dir(rel, &opts)
    }
}

/// A `File` on the same open directory, for setting its times. On Linux a
/// `Dir` holds an `O_PATH` descriptor, which cannot change times, so the
/// directory is opened again through it.
pub(super) fn dir_as_file(dir: &Dir) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        Ok(dir.open(".")?.into_std())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;
        Ok(dir.as_handle().try_clone_to_owned()?.into())
    }
}

/// Sets or clears the read-only state of an open file: a read-only file has
/// no write permission bits, and clearing it gives the owner write
/// permission back. A file already in that state is left alone, so a file
/// the server can write but does not own takes the other attributes.
#[cfg(unix)]
fn set_read_only(file: &std::fs::File, read_only: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut perms = file.metadata()?.permissions();
    let mode = perms.mode();
    let wanted = if read_only {
        mode & !0o222
    } else {
        mode | 0o200
    };
    if wanted == mode {
        return Ok(());
    }
    perms.set_mode(wanted);
    file.set_permissions(perms)
}

/// Gives the file or directory `file` is open on the attributes
/// `attributes` (MS-FSCC 2.6). Windows stores them as the host's
/// attributes; a handle opened without FILE_WRITE_ATTRIBUTES sets them
/// through a second handle that has only that access. Other hosts store
/// READONLY on a file and ignore the rest.
#[cfg_attr(
    windows,
    expect(unused_variables, reason = "is_dir is used on Unix only")
)]
pub(super) fn set_host_attributes(
    file: &std::fs::File,
    attributes: u32,
    is_dir: bool,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        if is_dir {
            return Ok(());
        }
        set_read_only(
            file,
            attributes & crate::backend::FILE_ATTRIBUTE_READONLY != 0,
        )
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FILE_WRITE_ATTRIBUTES, FileBasicInfo,
            SetFileInformationByHandle,
        };
        // 0 leaves a time unchanged, and attributes of 0 would too, so no
        // attributes are sent as FILE_ATTRIBUTE_NORMAL.
        let info = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: if attributes == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                attributes
            },
        };
        let set = |file: &std::fs::File| {
            // SAFETY: `info` is a live local of the size passed, and the
            // handle stays open for the call.
            let ok = unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle() as HANDLE,
                    FileBasicInfo,
                    (&raw const info).cast(),
                    std::mem::size_of::<FILE_BASIC_INFO>() as u32,
                )
            };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        match set(file) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                set(&super::windows_dir::reopen(file, FILE_WRITE_ATTRIBUTES)?)
            }
            result => result,
        }
    }
}

/// Host times for `times`. The change time is left to the host. Hosts other
/// than Windows and macOS have no call that sets the creation time, so it is
/// ignored there, as is a time the host's clock cannot hold.
pub(super) fn host_file_times(times: FileTimes) -> std::fs::FileTimes {
    let host_time = |ft: Option<u64>| ft.and_then(filetime_to_system_time);
    let mut out = std::fs::FileTimes::new();
    if let Some(t) = host_time(times.last_write_time) {
        out = out.set_modified(t);
    }
    if let Some(t) = host_time(times.last_access_time) {
        out = out.set_accessed(t);
    }
    #[cfg(any(windows, target_os = "macos"))]
    if let Some(t) = host_time(times.creation_time) {
        out = set_created(out, t);
    }
    out
}

#[cfg(windows)]
fn set_created(times: std::fs::FileTimes, t: SystemTime) -> std::fs::FileTimes {
    use std::os::windows::fs::FileTimesExt as _;
    times.set_created(t)
}

#[cfg(target_os = "macos")]
fn set_created(times: std::fs::FileTimes, t: SystemTime) -> std::fs::FileTimes {
    use std::os::macos::fs::FileTimesExt as _;
    times.set_created(t)
}

// ---------------------------------------------------------------------------
// FILETIME conversion
// ---------------------------------------------------------------------------

/// The host time of the FILETIME `ft`, before 1970 too; `None` where the
/// host's clock cannot hold it.
pub(super) fn filetime_to_system_time(ft: u64) -> Option<SystemTime> {
    let ticks = |n: u64| Duration::new(n / 10_000_000, (n % 10_000_000) as u32 * 100);
    match ft.checked_sub(FILETIME_OFFSET) {
        Some(after) => UNIX_EPOCH.checked_add(ticks(after)),
        None => UNIX_EPOCH.checked_sub(ticks(FILETIME_OFFSET - ft)),
    }
}

// ---------------------------------------------------------------------------
// FileInfo construction
// ---------------------------------------------------------------------------

fn file_size_from_metadata(md: &Metadata) -> u64 {
    // Unix hosts report the size of a directory's index; clients expect 0.
    if md.is_dir() { 0 } else { md.len() }
}

pub(super) fn file_info_from_metadata(
    name: String,
    md: &Metadata,
    root_dev: Option<u64>,
) -> FileInfo {
    let len = file_size_from_metadata(md);
    let modified = md.modified().ok().map(|t| t.into_std());
    let accessed = md.accessed().ok().map(|t| t.into_std());
    let created = md.created().ok().map(|t| t.into_std());

    // A missing timestamp falls back to another available one, then to the
    // UNIX epoch.
    let modified = modified
        .or(created)
        .or(accessed)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let accessed = accessed.unwrap_or(modified);
    let created = created.unwrap_or(modified);

    FileInfo {
        name,
        end_of_file: len,
        allocation_size: len,
        creation_time: system_time_to_filetime(created),
        last_access_time: system_time_to_filetime(accessed),
        last_write_time: system_time_to_filetime(modified),
        change_time: system_time_to_filetime(modified),
        is_directory: md.is_dir(),
        // On Unix a directory reports no READONLY.
        read_only: (cfg!(windows) || !md.is_dir()) && md.permissions().readonly(),
        file_index: file_index(root_dev, file_key(md)),
        unix_mode: unix_mode(md),
        ea_size: 0,
        file_attributes: host_attributes(md),
    }
}

/// The attributes the host stores for the file of `md`: those of Windows,
/// none elsewhere.
fn host_attributes(md: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        let _ = md;
        0
    }
    #[cfg(windows)]
    {
        md.file_attributes()
    }
}

/// The POSIX mode of `md`, on hosts that have one.
fn unix_mode(md: &Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt as _;
        Some(md.mode())
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        None
    }
}

// ---------------------------------------------------------------------------
// Directory listing
// ---------------------------------------------------------------------------

pub(super) struct ListedDir<'a> {
    pub(super) dir: &'a Arc<Dir>,
    pub(super) root: &'a Arc<Dir>,
    pub(super) hidden: Option<(u64, u64)>,
    #[cfg(target_os = "linux")]
    lookup: volume::NameLookup,
    hidden_name: Option<(&'static str, bool)>,
    #[cfg(target_os = "linux")]
    store_name: Option<&'static str>,
}

impl<'a> ListedDir<'a> {
    #[cfg(target_os = "linux")]
    fn new(
        dir: &'a Arc<Dir>,
        root: &'a Arc<Dir>,
        store: Option<&super::streams::Store>,
        hidden_name: Option<&'static str>,
    ) -> io::Result<Self> {
        let lookup = volume::name_lookup(dir);
        Ok(Self {
            dir,
            root,
            lookup,
            hidden: store.map(|s| s.key()).transpose()?.flatten(),
            store_name: store.and_then(|s| s.hidden_name()),
            hidden_name: hidden_name.map(|name| (name, lookup.case_sensitive())),
        })
    }

    pub(super) fn hides(&self, name: &str) -> bool {
        self.hidden_name
            .is_some_and(|(hidden, case_sensitive)| is_hidden(name, hidden, case_sensitive))
    }

    /// Metadata of a listed entry as an open of its name sees it: a symlink
    /// reports its target, or itself when the target cannot be reached inside
    /// the share.
    fn listed_metadata(
        &self,
        _dir: &Dir,
        name: &str,
        ty: super::dir::FileType,
        nofollow: impl FnOnce() -> io::Result<Metadata>,
    ) -> io::Result<(Metadata, Option<std::fs::File>)> {
        if ty.is_symlink() {
            #[cfg(target_os = "linux")]
            match self.link_target(name) {
                Ok((file, md)) => return Ok((md, Some(file))),
                Err(e) if is_in_store(&e) => return Err(e),
                Err(_) => {}
            }
            #[cfg(target_os = "macos")]
            if let Ok(md) = self.with_link(name, |path| self.root.metadata(path)) {
                return Ok((md, None));
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            if let Ok(md) = _dir.metadata(name) {
                return Ok((md, None));
            }
        }
        Ok((nofollow()?, None))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn link_target(&self, name: &str) -> io::Result<(std::fs::File, Metadata)> {
        use rustix::fs::{Mode, OFlags, openat};

        let at = resolve_from(
            self.root,
            self.dir,
            Path::new(name),
            self.hidden,
            self.store_name,
            true,
            None,
        )?;
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = std::fs::File::from(openat(&*at.base, &at.rel, flags, Mode::empty())?);
        let md = Metadata::from_file(&file)?;
        if md.file_type().is_symlink() {
            return Err(changed());
        }
        if self.hidden.is_some() && file_key(&md) == self.hidden {
            return Err(in_store());
        }
        Ok((file, md))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn with_link<T>(
        &self,
        name: &str,
        lookup: impl Fn(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        use std::os::unix::ffi::OsStrExt as _;
        let path = |dir: &Dir| -> io::Result<PathBuf> {
            let path = rustix::fs::getpath(dir)?;
            Ok(std::ffi::OsStr::from_bytes(path.as_bytes()).into())
        };
        let held = file_key(&self.dir.dir_metadata()?);
        for _ in 0..2 {
            let dir = path(self.dir)?;
            let rel = dir.strip_prefix(path(self.root)?).map_err(|_| changed())?;
            let parent = if rel.as_os_str().is_empty() {
                Path::new(".")
            } else {
                rel
            };
            let link = self.dir.symlink_metadata(name)?;
            let same_parent = || {
                held.is_some()
                    && self.root.metadata(parent).ok().and_then(|md| file_key(&md)) == held
            };
            if !link.file_type().is_symlink() || !same_parent() {
                continue;
            }
            let result = lookup(&rel.join(name));
            if same_parent() && file_key(&self.dir.symlink_metadata(name)?) == file_key(&link) {
                return result;
            }
        }
        Err(changed())
    }
}

// On macOS, count NFC characters for wildcards and keep the stored spelling for I/O.
fn match_text(text: &str) -> std::borrow::Cow<'_, str> {
    #[cfg(target_os = "macos")]
    if !text.is_ascii() {
        use unicode_normalization::UnicodeNormalization as _;
        return text.nfc().collect::<String>().into();
    }
    text.into()
}

/// Entries of `dir` whose names match `pattern`, every entry for `None`.
/// Names a client could not open again are left out, entries that resolve
/// to the object with the host identity `hidden`, and the name of
/// `hidden_name` under its case rule. With `eas`, each entry carries the
/// size of its extended attributes. Windows holds `dir` for the whole listing.
#[cfg_attr(
    not(any(target_os = "linux", windows)),
    expect(
        unused_variables,
        reason = "only Linux and Windows list extended attributes"
    )
)]
fn list_entries(
    listed: &ListedDir<'_>,
    pattern: Option<&str>,
    root_dev: Option<u64>,
    eas: bool,
    #[cfg(all(test, unix))] before_stat: Option<tests::StatHook>,
) -> io::Result<Vec<SmbDirEntry>> {
    let dir = &**listed.dir;
    #[cfg(windows)]
    let held = dir.pin_for_listing(listed.root)?;
    #[cfg(windows)]
    let dir = &held;
    let pattern = pattern.filter(|p| !matches!(*p, "" | "*" | "*.*"));
    let make_entry = |name: &str,
                      md: Metadata,
                      _target: Option<std::fs::File>,
                      #[cfg(windows)] ea_size: Option<u32>| {
        if listed.hidden.is_some() && file_key(&md) == listed.hidden {
            return None;
        }
        #[cfg_attr(
            not(any(target_os = "linux", windows)),
            expect(unused_mut, reason = "only Linux and Windows list extended attributes")
        )]
        let mut info = file_info_from_metadata(name.to_owned(), &md, root_dev);
        #[cfg(target_os = "linux")]
        if eas {
            info.ea_size = listed_ea_size(dir, name, &md, _target.as_ref());
        }
        #[cfg(windows)]
        if eas {
            info.ea_size = ea_size.unwrap_or_else(|| {
                super::windows_eas::entry_size(dir, name).unwrap_or_else(|e| {
                    debug!(error = %e, name, "extended attribute size not read");
                    0
                })
            });
        }
        Some(SmbDirEntry { info })
    };
    #[cfg(target_os = "linux")]
    let case_sensitive = listed.lookup.case_sensitive();
    #[cfg(not(target_os = "linux"))]
    let case_sensitive = pattern.is_some() && volume::is_case_sensitive(dir);

    #[cfg(target_os = "linux")]
    if listed.lookup == volume::NameLookup::Exact
        && let Some(name) = pattern.filter(|p| is_valid_component(p))
    {
        use rustix::fs::{Access, AtFlags, accessat};

        // A searchable directory need not be readable by a listing.
        if accessat(dir, ".", Access::READ_OK, AtFlags::EACCESS).is_ok() {
            if listed.hides(name) {
                return Ok(Vec::new());
            }
            let lookup = || {
                #[cfg(test)]
                if let Some(hook) = &before_stat {
                    hook(name)?;
                }
                dir.symlink_metadata(name)
            };
            match lookup() {
                Ok(md) if md.file_type().is_symlink() => match listed.link_target(name) {
                    Ok((file, md)) => {
                        return Ok(make_entry(name, md, Some(file)).into_iter().collect());
                    }
                    Err(e) if is_in_store(&e) => return Ok(Vec::new()),
                    // Reading the link can update its access time or race with removal.
                    Err(_) => {}
                },
                Ok(md) => return Ok(make_entry(name, md, None).into_iter().collect()),
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ENAMETOOLONG) =>
                {
                    return Ok(Vec::new());
                }
                // The scan can supply a file type and inode when stat fails.
                Err(_) => {}
            }
        }
    }
    let pattern = pattern.map(|p| Pattern::new(&match_text(p), !case_sensitive));
    let mut out = Vec::new();
    for entry in dir.entries()? {
        let entry = entry?;
        let os_name = entry.file_name();
        if os_name == "." || os_name == ".." {
            continue;
        }
        let Some(name) = os_name.to_str().filter(|n| is_valid_component(n)) else {
            debug!(name = ?os_name, "listing leaves out a name clients cannot open");
            continue;
        };
        if pattern
            .as_ref()
            .is_some_and(|p| !p.matches(&match_text(name)))
            || listed.hides(name)
        {
            continue;
        }
        let file_type = entry.file_type();
        #[cfg(unix)]
        let scan_type = file_type.as_ref().ok().copied();
        let metadata = file_type.and_then(|ty| {
            #[cfg(all(test, unix))]
            if let Some(hook) = &before_stat {
                hook(name)?;
            }
            listed.listed_metadata(dir, name, ty, || entry_metadata(dir, &entry))
        });
        let (md, target) = match metadata {
            Ok(found) => found,
            // Removed since the scan, or a link into the stream store.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            #[cfg(unix)]
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied
                    || matches!(
                        e.raw_os_error(),
                        Some(libc::EACCES | libc::ENOTCONN | libc::ESTALE | libc::EIO)
                    ) =>
            {
                #[cfg(target_os = "linux")]
                use cap_std::fs::MetadataExt as _;
                #[cfg(target_os = "linux")]
                if (listed.hidden.is_some() || listed.store_name.is_some())
                    && scan_type.is_none_or(|ty| ty.is_symlink())
                {
                    continue;
                }
                // Without stat, identify the store by its inode in the scan.
                #[cfg(target_os = "linux")]
                if let Some((dev, ino)) = listed.hidden
                    && rustix::fs::DirEntryExt::ino(&entry) == ino
                    && dir.dir_metadata().ok().is_none_or(|md| md.dev() == dev)
                {
                    continue;
                }
                let mut info = FileInfo::new(name);
                info.is_directory = scan_type.is_some_and(|ty| ty.is_dir());
                out.push(SmbDirEntry { info });
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Some(entry) = make_entry(
            name,
            md,
            target,
            #[cfg(windows)]
            entry.ea_size(),
        ) {
            out.push(entry);
        }
    }
    Ok(out)
}

/// [`FileInfo::ea_size`] of a listed entry with metadata `md`, as an open
/// of its name sees it; 0 when it cannot be read.
#[cfg(target_os = "linux")]
fn listed_ea_size(dir: &Dir, name: &str, md: &Metadata, target: Option<&std::fs::File>) -> u32 {
    use super::eas::{Source, size};
    if !md.is_file() && !md.is_dir() {
        return 0;
    }
    let sized = if let Some(file) = target {
        size(&Source::fd(file))
    } else {
        size(&Source::entry(dir, name))
    };
    sized.unwrap_or_else(|e| {
        debug!(error = %e, name, "extended attribute size not read");
        0
    })
}

/// [`FileInfo::ea_size`] of the file `file` is open on, 0 when it cannot
/// be read: a stat does not fail on it.
fn host_ea_size(file: &std::fs::File) -> u32 {
    #[cfg(target_os = "linux")]
    let size = super::eas::size(&super::eas::Source::File(file));
    #[cfg(windows)]
    let size = super::windows_eas::size(file);
    #[cfg(not(any(target_os = "linux", windows)))]
    let size: io::Result<u32> = {
        let _ = file;
        Ok(0)
    };
    best_effort(size)
}

/// [`FileInfo::ea_size`] of the directory `dir` is open on, 0 when it
/// cannot be read. On Linux it is read through the descriptor's path, so a
/// directory the server may only traverse costs no open.
fn dir_ea_size(dir: &Dir) -> u32 {
    #[cfg(target_os = "linux")]
    let size = super::eas::size(&super::eas::Source::fd(dir));
    #[cfg(windows)]
    let size = dir_as_file(dir).and_then(|file| super::windows_eas::size(&file));
    #[cfg(not(any(target_os = "linux", windows)))]
    let size: io::Result<u32> = {
        let _ = dir;
        Ok(0)
    };
    best_effort(size)
}

fn best_effort(size: io::Result<u32>) -> u32 {
    size.unwrap_or_else(|e| {
        debug!(error = %e, "extended attribute size not read");
        0
    })
}

/// The extended attributes of the file or directory `file` is open on.
fn host_eas(file: &std::fs::File) -> io::Result<Vec<crate::Ea>> {
    #[cfg(target_os = "linux")]
    {
        super::eas::list(file)
    }
    #[cfg(windows)]
    {
        super::windows_eas::list(file)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = file;
        Ok(Vec::new())
    }
}

/// Changes the extended attributes of the file or directory `file` is open
/// on, as [`Handle::set_eas`] does. On Linux, the lock of the file among
/// `open` is held throughout, as for every change of its named streams.
#[cfg_attr(
    not(target_os = "linux"),
    expect(unused_variables, reason = "only Linux shares a lock with the streams")
)]
fn host_set_eas(
    file: &std::fs::File,
    eas: &[crate::Ea],
    open: Option<&Arc<OpenStreamsOf>>,
) -> SmbResult<()> {
    #[cfg(target_os = "linux")]
    {
        let entry = match open {
            Some(open) => {
                let md = Metadata::from_file(file).map_err(io_to_smb)?;
                let key = file_key(&md).ok_or(SmbError::NotSupported)?;
                Some(open.file(key))
            }
            None => None,
        };
        let _locked = entry
            .as_ref()
            .map(|entry| super::open_streams::lock(&entry.open));
        super::eas::set(file, eas)
    }
    #[cfg(windows)]
    {
        super::windows_eas::set(file, eas)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (file, eas);
        Err(SmbError::NotSupported)
    }
}

/// The named streams open through a backend, whose per-file lock changes of
/// extended attributes take on Linux.
#[cfg(target_os = "linux")]
type OpenStreamsOf = super::open_streams::OpenStreams;
#[cfg(not(target_os = "linux"))]
type OpenStreamsOf = ();

/// What the extended attribute calls of a handle work on.
enum EaTarget {
    File(Arc<LocalFile>),
    Dir(Arc<Dir>),
}

impl EaTarget {
    /// A file handle on it; a directory is opened again for one.
    fn file(&self) -> io::Result<Arc<LocalFile>> {
        match self {
            EaTarget::File(file) => Ok(Arc::clone(file)),
            EaTarget::Dir(dir) => {
                let file = dir_as_file(dir)?;
                #[cfg(windows)]
                let file = LocalFile::from(file);
                Ok(Arc::new(file))
            }
        }
    }
}

/// True if `dir` has no entries besides `.` and `..`.
fn dir_is_empty(dir: &Dir) -> io::Result<bool> {
    for entry in dir.entries()? {
        let name = entry?.file_name();
        if name != "." && name != ".." {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// ShareBackend impl
// ---------------------------------------------------------------------------

impl LocalFsBackend {
    /// True if a directory on the way to `path` is missing or is not a
    /// directory.
    async fn parent_missing(&self, path: &SmbPath) -> bool {
        let Some(parent) = path.parent().filter(|p| !p.is_root()) else {
            return false;
        };
        let rel = to_rel_path(&parent);
        let root = Arc::clone(&self.root);
        spawn_blocking(move || !root.metadata(&rel).is_ok_and(|md| md.is_dir()))
            .await
            .unwrap_or(false)
    }

    /// `made`, the result of a create at `at`. A create whose name another
    /// entry took while the name was corrected left the entry it made
    /// under a temporary name, which is deleted here, a directory with
    /// `is_dir`.
    #[cfg(windows)]
    async fn discard_collided<T>(
        &self,
        at: &Located,
        is_dir: bool,
        made: io::Result<T>,
    ) -> io::Result<T> {
        use std::os::windows::ffi::OsStringExt as _;

        let Err(e) = made else {
            return made;
        };
        let Some(left) = super::windows_dir::collided(&e) else {
            return Err(e);
        };
        let name = std::ffi::OsString::from_wide(&left.aside);
        let rel = at.rel.parent().unwrap_or(Path::new("")).join(name);
        let shown = rel.display().to_string();
        let (trash, root) = (Arc::clone(&self.trash), Arc::clone(&at.base));
        let removed = spawn_blocking(move || trash.remove(&root, &rel, is_dir))
            .await
            .map_err(join_to_io)
            .and_then(|removed| removed);
        if let Err(removed) = removed {
            tracing::warn!(name = %shown, error = %removed, "a new entry was left under a temporary name");
        }
        Err(e)
    }

    async fn open_entry(
        &self,
        path: &SmbPath,
        located: Located,
        opts: OpenOptions,
        metadata_only: bool,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        // 1. Read-only check: any open that requests creation, write access,
        //    truncation, or overwrite is rejected up front. Pure read opens
        //    pass through.
        if self.read_only && writes(&opts) {
            return Err(SmbError::AccessDenied);
        }

        let root = Arc::clone(&located.base);
        let rel = located.rel.clone();
        let read_only = self.read_only;
        let directory = opts.directory;
        let non_directory = opts.non_directory;
        let write_attributes = opts.write_attributes;

        let existing = {
            let root = Arc::clone(&root);
            let rel = rel.clone();
            spawn_blocking(move || -> io::Result<Option<super::dir::FileType>> {
                match root.metadata(&rel) {
                    Ok(md) => Ok(Some(md.file_type())),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e),
                }
            })
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
            .map_err(io_to_smb)?
        };
        let special = existing.is_some_and(|ty| is_special(&ty));
        if special
            && !(cfg!(windows)
                && metadata_only
                && !opts.write
                && matches!(opts.intent, OpenIntent::Open | OpenIntent::OpenOrCreate))
        {
            return Err(SmbError::SpecialFile);
        }

        let dir_intent = if directory {
            Some(opts.intent)
        } else if existing.is_some_and(|ty| ty.is_dir()) {
            if non_directory {
                return Err(SmbError::IsDirectory);
            }
            match opts.intent {
                OpenIntent::Open | OpenIntent::OpenOrCreate => Some(OpenIntent::Open),
                OpenIntent::Create => return Err(SmbError::Exists),
                OpenIntent::Truncate | OpenIntent::OverwriteOrCreate => {
                    return Err(SmbError::IsDirectory);
                }
            }
        } else {
            None
        };

        if let Some(intent) = dir_intent {
            let at = located.clone();
            #[cfg(target_os = "linux")]
            let store = self.store.clone();
            let made = spawn_blocking(move || {
                let action = match intent {
                    OpenIntent::Open => OpenAction::Opened,
                    OpenIntent::Create => {
                        root.create_dir(&rel)?;
                        OpenAction::Created
                    }
                    OpenIntent::OpenOrCreate => match root.create_dir(&rel) {
                        Ok(()) => OpenAction::Created,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => OpenAction::Opened,
                        Err(e) => return Err(e),
                    },
                    OpenIntent::Truncate | OpenIntent::OverwriteOrCreate => {
                        // Truncating a directory has no meaning; reject.
                        return Err(io::Error::from(io::ErrorKind::InvalidInput));
                    }
                };
                let dir = open_dir_handle(&root, &rel, write_attributes, special)?;
                at.verify(&dir)?;
                #[cfg(target_os = "linux")]
                let dir = {
                    // Both directory descriptors keep their identity across renames.
                    let hidden = match store {
                        Some(store) => store.hidden_in(&dir)?,
                        None => None,
                    };
                    (dir, hidden)
                };
                Ok((dir, action))
            })
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?;
            #[cfg(windows)]
            let made = self.discard_collided(&located, true, made).await;
            let (dir_handle, action) = made.map_err(io_to_smb)?;
            #[cfg(target_os = "linux")]
            let (dir_handle, hidden_name) = dir_handle;

            let handle: Box<dyn Handle> = Box::new(LocalHandle::Dir {
                root: Arc::clone(&self.root),
                name: file_name_for(path),
                root_dev: self.root_dev,
                dir_handle: Arc::new(dir_handle),
                #[cfg(target_os = "linux")]
                hidden_name,
                read_only,
                eas: self.eas,
                #[cfg(target_os = "linux")]
                open: self.streams.clone(),
                #[cfg(target_os = "linux")]
                hub: self.hub.clone(),
                #[cfg(target_os = "linux")]
                store: self.store.clone(),
                #[cfg(windows)]
                trash: Arc::clone(&self.trash),
            });
            return Ok((handle, action));
        }

        // 2. Open the file for the intent.
        #[cfg(windows)]
        let at = located.clone();
        let opened = spawn_blocking(move || {
            #[cfg(target_os = "linux")]
            if located.checked {
                let (file, action) = open_file_nofollow(&root, &rel, opts)?;
                located.verify(&file)?;
                return Ok((file, action));
            }
            #[cfg(windows)]
            if special {
                let mut options = DirOpenOptions::new();
                options.access_mode(attribute_access(write_attributes));
                let file = root.open_with(&rel, &options)?;
                located.verify(&file)?;
                return Ok((file, OpenAction::Opened));
            }
            let (file, action) = open_file(&root, &rel, opts)?;
            located.verify(&file)?;
            #[cfg(unix)]
            let file = file.into_std();
            #[cfg(windows)]
            let file = if writes(&opts) {
                file.track_writer(&root)?
            } else {
                file
            };
            Ok::<_, io::Error>((file, action))
        })
        .await
        .map_err(join_to_io)
        .map_err(io_to_smb)?;
        #[cfg(windows)]
        let opened = self.discard_collided(&at, false, opened).await;
        let (file, action) = opened.map_err(open_to_smb)?;

        let handle: Box<dyn Handle> = Box::new(LocalHandle::File {
            name: file_name_for(path),
            root_dev: self.root_dev,
            file: Arc::new(file),
            read_only,
            eas: self.eas,
            #[cfg(target_os = "linux")]
            open: self.streams.clone(),
            #[cfg(target_os = "linux")]
            store: self.store.clone(),
        });
        Ok((handle, action))
    }
}

#[cfg(windows)]
fn attribute_access(write: bool) -> u32 {
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES};
    FILE_READ_ATTRIBUTES | if write { FILE_WRITE_ATTRIBUTES } else { 0 }
}

/// Entries refused before opening, including for an exclusive create
/// that would otherwise report a name collision.
fn is_special(ty: &super::dir::FileType) -> bool {
    #[cfg(unix)]
    {
        use cap_std::fs::FileTypeExt as _;
        ty.is_fifo() || ty.is_socket() || ty.is_char_device() || ty.is_block_device()
    }
    #[cfg(windows)]
    {
        ty.is_non_surrogate_reparse_point()
    }
}

/// Check the opened file before truncating it. A privileged open can
/// succeed even when the file has no write bits.
#[cfg(unix)]
fn finish_file_open(
    fd: &impl std::os::fd::AsFd,
    opts: OpenOptions,
    action: OpenAction,
) -> io::Result<()> {
    use rustix::fs::{FileType, OFlags};
    let mode = rustix::fs::fstat(fd)?.st_mode;
    if FileType::from_raw_mode(mode) != FileType::RegularFile {
        return Err(changed());
    }
    if mode & 0o222 == 0
        && (action == OpenAction::Overwritten || (action == OpenAction::Opened && opts.write))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let flags = rustix::fs::fcntl_getfl(fd)?;
    rustix::fs::fcntl_setfl(fd, flags.difference(OFlags::NONBLOCK))?;
    if action == OpenAction::Overwritten {
        rustix::fs::ftruncate(fd, 0)?;
    }
    Ok(())
}

/// The error of a file open. On Linux an open that a file lease of another
/// process conflicts with fails with EWOULDBLOCK, as the open does not
/// block, after the kernel has started breaking the lease; it becomes a
/// sharing violation, which clients retry.
fn open_to_smb(e: io::Error) -> SmbError {
    #[cfg(target_os = "linux")]
    if e.kind() == io::ErrorKind::WouldBlock {
        return SmbError::Sharing;
    }
    io_to_smb(e)
}

/// Opens `rel` below `root` with `options`. On Unix an open that fails on a
/// name a FIFO, a socket or a device node took since it was checked fails
/// as changed, so the open is looked at again.
#[cfg(unix)]
fn open_with(root: &Dir, rel: &Path, options: &DirOpenOptions) -> io::Result<super::dir::File> {
    root.open_with(rel, options).map_err(|e| {
        if root
            .metadata(rel)
            .is_ok_and(|md| is_special(&md.file_type()))
        {
            changed()
        } else {
            e
        }
    })
}

#[cfg(windows)]
fn open_with(root: &Dir, rel: &Path, options: &DirOpenOptions) -> io::Result<super::dir::File> {
    root.open_with(rel, options)
}

/// True if `name` in `dir`, not following a final symlink, is a FIFO, a
/// socket or a device node.
#[cfg(target_os = "linux")]
fn special_at(dir: &Dir, name: &Path) -> bool {
    use rustix::fs::{AtFlags, FileType};
    rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| {
        matches!(
            FileType::from_raw_mode(st.st_mode),
            FileType::Fifo | FileType::Socket | FileType::CharacterDevice | FileType::BlockDevice
        )
    })
}

/// True if an open with `opts` may change the file: it asks for write
/// access, or its disposition may create or truncate.
fn writes(opts: &OpenOptions) -> bool {
    opts.write || opts.write_attributes || opts.intent != OpenIntent::Open
}

/// Opens the file `rel` below `root` for `opts.intent`. OPEN_IF opens an
/// existing file with the access `opts` asks for, so a read-only file opens
/// for reading.
fn open_file(
    root: &Dir,
    rel: &Path,
    opts: OpenOptions,
) -> io::Result<(super::dir::File, OpenAction)> {
    let existing = existing_file_options(&opts);
    let mut created = DirOpenOptions::new();
    created.read(opts.read).write(true).create_new(true);
    let mut truncated = DirOpenOptions::new();
    truncated.read(opts.read).write(true);
    #[cfg(unix)]
    for options in [&mut created, &mut truncated] {
        use cap_std::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let not_found = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let exists = |e: &io::Error| e.kind() == io::ErrorKind::AlreadyExists;
    let (file, action) = match opts.intent {
        OpenIntent::Open => (open_with(root, rel, &existing)?, OpenAction::Opened),
        OpenIntent::Create => (open_with(root, rel, &created)?, OpenAction::Created),
        OpenIntent::Truncate => (open_with(root, rel, &truncated)?, OpenAction::Overwritten),
        // The file can appear or vanish between the two calls, so each pair
        // is tried a second time.
        OpenIntent::OpenOrCreate => {
            let mut attempt = 0;
            loop {
                attempt += 1;
                match open_with(root, rel, &existing) {
                    Ok(f) => break (f, OpenAction::Opened),
                    Err(e) if not_found(&e) => {}
                    Err(e) => return Err(e),
                }
                match open_with(root, rel, &created) {
                    Ok(f) => break (f, OpenAction::Created),
                    Err(e) if exists(&e) && attempt < 2 => {}
                    Err(e) => return Err(e),
                }
            }
        }
        OpenIntent::OverwriteOrCreate => {
            let mut attempt = 0;
            loop {
                attempt += 1;
                match open_with(root, rel, &created) {
                    Ok(f) => break (f, OpenAction::Created),
                    Err(e) if exists(&e) => {}
                    Err(e) => return Err(e),
                }
                match open_with(root, rel, &truncated) {
                    Ok(f) => break (f, OpenAction::Overwritten),
                    Err(e) if not_found(&e) && attempt < 2 => {}
                    Err(e) => return Err(e),
                }
            }
        }
    };
    #[cfg(unix)]
    finish_file_open(&file, opts, action)?;
    #[cfg(windows)]
    if action == OpenAction::Overwritten {
        // Windows refuses to truncate a HIDDEN or SYSTEM file as it opens it.
        file.set_len(0)?;
    }
    Ok((file, action))
}

/// Opens the file `name` in `dir` for `opts.intent`, as [`open_file`]
/// does, without following a symlink: a name that became one since it was
/// looked up fails as changed, before anything is truncated.
#[cfg(target_os = "linux")]
fn open_file_nofollow(
    dir: &Dir,
    name: &Path,
    opts: OpenOptions,
) -> io::Result<(std::fs::File, OpenAction)> {
    use rustix::fs::{Mode, OFlags};

    let base = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    let access = |write: bool| match (opts.read, write) {
        (true, true) => OFlags::RDWR,
        (false, true) => OFlags::WRONLY,
        _ => OFlags::RDONLY,
    };
    let existing = base
        | if opts.write {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
    let created = base | access(true) | OFlags::CREATE | OFlags::EXCL;
    let truncated = base | access(true);
    let open = |flags: OFlags| -> io::Result<std::fs::File> {
        match rustix::fs::openat(dir, name, flags, Mode::from_raw_mode(0o666)) {
            Ok(fd) => Ok(std::fs::File::from(fd)),
            Err(rustix::io::Errno::LOOP) => Err(changed()),
            Err(_) if special_at(dir, name) => Err(changed()),
            Err(e) => Err(e.into()),
        }
    };
    let not_found = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let exists = |e: &io::Error| e.kind() == io::ErrorKind::AlreadyExists;
    let (file, action) = match opts.intent {
        OpenIntent::Open => (open(existing)?, OpenAction::Opened),
        OpenIntent::Create => (open(created)?, OpenAction::Created),
        OpenIntent::Truncate => (open(truncated)?, OpenAction::Overwritten),
        // The file can appear or vanish between the two calls, so each pair
        // is tried a second time.
        OpenIntent::OpenOrCreate => {
            let mut attempt = 0;
            loop {
                attempt += 1;
                match open(existing) {
                    Ok(f) => break (f, OpenAction::Opened),
                    Err(e) if not_found(&e) => {}
                    Err(e) => return Err(e),
                }
                match open(created) {
                    Ok(f) => break (f, OpenAction::Created),
                    Err(e) if exists(&e) && attempt < 2 => {}
                    Err(e) => return Err(e),
                }
            }
        }
        OpenIntent::OverwriteOrCreate => {
            let mut attempt = 0;
            loop {
                attempt += 1;
                match open(created) {
                    Ok(f) => break (f, OpenAction::Created),
                    Err(e) if exists(&e) => {}
                    Err(e) => return Err(e),
                }
                match open(truncated) {
                    Ok(f) => break (f, OpenAction::Overwritten),
                    Err(e) if not_found(&e) && attempt < 2 => {}
                    Err(e) => return Err(e),
                }
            }
        }
    };
    finish_file_open(&file, opts, action)?;
    Ok((file, action))
}

/// `Dir` options that open an existing file with the access `opts` asks
/// for, and on Unix without blocking.
fn existing_file_options(opts: &OpenOptions) -> DirOpenOptions {
    let mut dir_opts = DirOpenOptions::new();
    dir_opts.read(true).write(opts.write);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        dir_opts.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    // Unix sets times and permissions through a read-only descriptor.
    // Windows needs the access right, which a read-only file grants without
    // write access.
    #[cfg(windows)]
    if opts.write_attributes && !opts.write {
        const GENERIC_READ: u32 = 0x8000_0000;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
        dir_opts.access_mode(GENERIC_READ | FILE_WRITE_ATTRIBUTES);
    }
    dir_opts
}

#[async_trait]
impl ShareBackend for LocalFsBackend {
    async fn resolve_path(&self, path: &SmbPath) -> SmbResult<PathResolution> {
        let result = PathResolution {
            supported: true,
            ..PathResolution::default()
        };
        if path.is_root() || self.reserves(path) {
            return Ok(result);
        }
        self.prepare_store().await;
        let root = Arc::clone(&self.root);
        let root_dev = self.root_dev;
        let rel = to_rel_path(path);
        #[cfg(target_os = "linux")]
        let store = self.store.clone();
        let mut walk = spawn_blocking(move || -> io::Result<LinkWalk> {
            let mut walk = LinkWalk {
                path: PathBuf::new(),
                result,
                root_dev,
            };
            #[cfg(target_os = "linux")]
            {
                let store = store.as_deref();
                let at = match resolve(&root, &rel, store, false, Some(&mut walk)) {
                    Err(e) if is_changed(&e) => {
                        walk.path.clear();
                        walk.result.ancestors.clear();
                        walk.result.visible_ancestors = None;
                        walk.result.traversed_symlinks.clear();
                        resolve(&root, &rel, store, false, Some(&mut walk))?
                    }
                    result => result?,
                };
                walk.path.push(at.rel);
                if walk.result.is_symlink {
                    let mut target = LinkWalk {
                        path: PathBuf::new(),
                        result: PathResolution::default(),
                        root_dev,
                    };
                    if let Ok(at) = resolve(&root, &rel, store, true, Some(&mut target))
                        && target.result.entry_index == 0
                        && at.rel != Path::new(".")
                    {
                        target.path.push(at.rel);
                        walk.result.missing_referent = target
                            .path
                            .to_str()
                            .and_then(|name| name.parse::<SmbPath>().ok())
                            .filter(|path| to_rel_path(path) == target.path);
                    }
                }
            }
            #[cfg(all(unix, not(target_os = "linux")))]
            walk_parent(&root, &rel, &mut walk)?;
            #[cfg(windows)]
            root.walk_link(&rel, &mut walk)?;
            Ok(walk)
        })
        .await
        .map_err(join_to_io)
        .map_err(io_to_smb)?
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::Interrupted => {
                SmbError::PathNotFound
            }
            _ => io_to_smb(e),
        })?;
        let canonical = walk
            .path
            .to_str()
            .and_then(|name| name.parse::<SmbPath>().ok())
            .filter(|resolved| resolved.components().len() == walk.result.ancestors.len() + 1);
        walk.result.stored_leaf =
            cfg!(target_os = "macos") && walk.result.entry_index != 0 && canonical.is_some();
        walk.result.canonical = canonical.filter(|resolved| resolved != path);
        Ok(walk.result)
    }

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
        let refused = match opts.intent {
            OpenIntent::Open | OpenIntent::Truncate => SmbError::NotFound,
            _ => SmbError::AccessDenied,
        };
        if self.reserves(path) {
            return Err(refused);
        }
        self.prepare_store().await;
        let mut tries = 0;
        let result = loop {
            let located = match self.locate_again(path, true).await {
                Ok(located) => located,
                Err(e) if is_in_store(&e) => return Err(refused),
                Err(e) => break Err(io_to_smb(e)),
            };
            #[cfg(test)]
            if let Some(f) = &self.after_locate {
                f();
            }
            match self.open_entry(path, located, opts, metadata_only).await {
                // The last name changed after it was looked up.
                Err(SmbError::Io(e)) if is_changed(&e) && tries == 0 => tries += 1,
                Err(SmbError::Io(e)) if is_changed(&e) => break Err(SmbError::NotFound),
                result => break result,
            }
        };
        if matches!(result, Err(SmbError::NotFound | SmbError::NotADirectory))
            && self.parent_missing(path).await
        {
            return Err(SmbError::PathNotFound);
        }
        result
    }

    #[cfg(unix)]
    async fn sync_parent(&self, path: &SmbPath) -> SmbResult<()> {
        let located = self.locate_for_unlink(path).await?;
        #[cfg(all(test, feature = "encryption"))]
        let sync_target = self.sync_target.clone();
        spawn_blocking(move || {
            let (parent, _) = parent_and_name(&located.base, &located.rel)?;
            let dir = dir_as_file(&parent)?;
            #[cfg(all(test, feature = "encryption"))]
            let dir = match sync_target {
                Some(target) => target(dir),
                None => dir,
            };
            dir.sync_all()
        })
        .await
        .map_err(join_to_io)
        .map_err(SmbError::Io)?
        .map_err(SmbError::Io)
    }

    #[cfg(unix)]
    async fn can_delete(&self, path: &SmbPath) -> SmbResult<()> {
        let located = self.locate_for_unlink(path).await?;
        spawn_blocking(move || check_delete(located))
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
            .map_err(io_to_smb)
    }

    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.unlink_open(path, 0).await
    }

    async fn unlink_open(&self, path: &SmbPath, expected_index: u64) -> SmbResult<()> {
        self.unlink_checked(path, expected_index, None).await
    }

    async fn unlink_open_entry(
        &self,
        path: &SmbPath,
        expected_index: u64,
        expect_symlink: bool,
    ) -> SmbResult<()> {
        self.unlink_checked(path, expected_index, Some(expect_symlink))
            .await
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
        if self.read_only {
            return Err(SmbError::AccessDenied);
        }
        if from.is_root() || to.is_root() {
            return Err(SmbError::NameInvalid);
        }
        if self.reserves(from) {
            return Err(SmbError::NotFound);
        }
        if self.reserves(to) {
            return Err(SmbError::AccessDenied);
        }
        self.prepare_store().await;
        let from_at = match self.locate_again(from, false).await {
            Ok(located) => located,
            Err(e) if is_in_store(&e) => return Err(SmbError::NotFound),
            Err(e) => return Err(io_to_smb(e)),
        };
        let to_at = match self.locate_again(to, false).await {
            Ok(located) => located,
            Err(e) if is_in_store(&e) => return Err(SmbError::AccessDenied),
            Err(e) if e.kind() == io::ErrorKind::NotFound && self.parent_missing(to).await => {
                return Err(SmbError::PathNotFound);
            }
            Err(e) => return Err(io_to_smb(e)),
        };
        let dot = Path::new(".");
        if (from_at.checked && from_at.rel == dot) || (to_at.checked && to_at.rel == dot) {
            return Err(SmbError::AccessDenied);
        }
        #[cfg(not(target_os = "macos"))]
        let (same_name, same_leaf) = {
            let case_sensitive = self.case_sensitive;
            let same_leaf = from.file_name().zip(to.file_name()).is_some_and(|(a, b)| {
                a == b || (!case_sensitive && a.to_lowercase() == b.to_lowercase())
            });
            (same_path(from, to, case_sensitive), same_leaf)
        };
        let (share, src, dst) = (Arc::clone(&self.root), to_rel_path(from), to_rel_path(to));
        #[cfg(target_os = "linux")]
        let store = self.store.clone();
        let (root, from) = (from_at.base, from_at.rel);
        let (to_root, to_path) = (to_at.base, to_at.rel);
        #[cfg(windows)]
        let trash = Arc::clone(&self.trash);

        // On Windows the target of a case-only rename is the source itself,
        // and a stat of it would open it under the target's spelling.
        #[cfg(windows)]
        let target_checked = !same_name;
        #[cfg(unix)]
        let target_checked = true;
        let root_dev = self.root_dev;
        #[cfg(test)]
        let after_locate = self.after_locate.clone();

        let result = spawn_blocking(move || -> io::Result<RenameOutcome> {
            let from_md = root.symlink_metadata(&from)?;
            let from_key = file_key(&from_md);
            if expected_source_index != 0 && file_index(root_dev, from_key) != expected_source_index
            {
                return Err(io::ErrorKind::NotFound.into());
            }
            let to_md = if target_checked {
                to_root.symlink_metadata(&to_path)
            } else {
                Err(io::ErrorKind::NotFound.into())
            };
            #[cfg(unix)]
            let rename = || root.rename(&from, &to_root, &to_path);
            #[cfg(windows)]
            let rename =
                || root.rename_checked(&from, &to_root, &to_path, from_key, replace_if_exists);
            match to_md {
                Ok(to_md) => {
                    let same_file = from_key.is_some() && from_key == file_key(&to_md);
                    // Different parent spellings can reach the same directory.
                    #[cfg(not(target_os = "macos"))]
                    let same_name = same_name
                        || (same_file
                            && same_leaf
                            && same_parent(&root, &from, &to_root, &to_path)?);
                    #[cfg(all(unix, not(target_os = "macos")))]
                    let same_name =
                        if same_file && !from_md.is_dir() && link_count(&from_md) > Some(1) {
                            same_parent(&root, &from, &to_root, &to_path)?
                                && same_link_name(&root, &from, &to_path, &from_md)?
                        } else {
                            same_name
                        };
                    #[cfg(windows)]
                    if same_file
                        && !same_name
                        && !from_md.is_dir()
                        && link_count(&from_md) > Some(1)
                        && same_parent(&root, &from, &to_root, &to_path)?
                        && root.stored_leaf(&from)? == to_root.stored_leaf(&to_path)?
                    {
                        // Renaming to the short name would make it the long name.
                        return Ok(RenameOutcome::Moved);
                    }
                    #[cfg(target_os = "macos")]
                    let same_name = if same_file {
                        let (src_dir, src_name) = parent_and_name(&root, &from)?;
                        let (dst_dir, dst_name) = parent_and_name(&to_root, &to_path)?;
                        file_key(&src_dir.dir_metadata()?) == file_key(&dst_dir.dir_metadata()?)
                            && (src_name == dst_name
                                || stored_link_name(&src_dir, &from_md, src_name)?
                                    == stored_link_name(&dst_dir, &to_md, dst_name)?)
                    } else {
                        false
                    };
                    #[cfg(unix)]
                    if same_file && same_name && from.file_name() == to_path.file_name() {
                        return Ok(RenameOutcome::Moved);
                    }
                    // A target that is the source under the same name, such
                    // as a case-only rename on a case-insensitive host, is
                    // not a collision.
                    if !(same_file && same_name) {
                        if !replace_if_exists {
                            return Err(io::ErrorKind::AlreadyExists.into());
                        }
                        if is_dir_entry(&to_md) {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                        if !same_file
                            && from_md.file_type().is_symlink()
                            && same_symlink_target(
                                &share,
                                &src,
                                &dst,
                                from_key,
                                &to_md,
                                #[cfg(target_os = "linux")]
                                store.as_deref(),
                            )?
                        {
                            if file_key(&root.symlink_metadata(&from)?) != from_key
                                || file_key(&to_root.symlink_metadata(&to_path)?)
                                    != file_key(&to_md)
                            {
                                return Err(io::ErrorKind::NotFound.into());
                            }
                            #[cfg(windows)]
                            trash.remove_checked(&root, &from, is_dir_entry(&from_md), from_key)?;
                            #[cfg(unix)]
                            root.remove_file(&from)?;
                            return Ok(RenameOutcome::KeptDestination);
                        }
                    }
                    // The host leaves both names in place when renaming one
                    // hard link over another, so the source link is removed.
                    // A file with one link reached under two spellings is a
                    // single entry and goes through the rename.
                    if same_file
                        && !same_name
                        && !from_md.is_dir()
                        && link_count(&from_md) > Some(1)
                    {
                        #[cfg(windows)]
                        trash.remove_checked(&root, &from, false, from_key)?;
                        #[cfg(unix)]
                        root.remove_file(&from)?;
                        return Ok(RenameOutcome::KeptDestination);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    #[cfg(test)]
                    if let Some(f) = after_locate {
                        f();
                    }
                    #[cfg(target_os = "macos")]
                    if !replace_if_exists {
                        let (src_dir, src_name) = parent_and_name(&root, &from)?;
                        let (dst_dir, dst_name) = parent_and_name(&to_root, &to_path)?;
                        rename_exclusive(&src_dir, src_name, &dst_dir, dst_name)?;
                        return Ok(RenameOutcome::Moved);
                    }
                    #[cfg(target_os = "linux")]
                    if !replace_if_exists {
                        use rustix::fs::{RenameFlags, renameat_with};
                        let (src_dir, src_name) = parent_and_name(&root, &from)?;
                        let (dst_dir, dst_name) = parent_and_name(&to_root, &to_path)?;
                        let result = renameat_with(
                            &*src_dir,
                            src_name,
                            &*dst_dir,
                            dst_name,
                            RenameFlags::NOREPLACE,
                        );
                        rename_with_fallback(result, rename)?;
                        return Ok(RenameOutcome::Moved);
                    }
                }
                Err(e) => return Err(e),
            }
            rename()?;
            Ok(RenameOutcome::Moved)
        })
        .await
        .map_err(join_to_io)
        .map_err(io_to_smb)?
        .map_err(io_to_smb);
        if matches!(result, Err(SmbError::NotFound | SmbError::NotADirectory))
            && self.parent_missing(to).await
        {
            return Err(SmbError::PathNotFound);
        }
        result
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            is_read_only: self.read_only,
            case_sensitive: self.case_sensitive,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            named_streams: self.streams.is_some(),
            #[cfg(windows)]
            named_streams: self.volume.is_some(),
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            named_streams: false,
            extended_attributes: self.eas,
            block_cloning: self.block_cloning && !self.read_only,
        }
    }

    async fn volume_info(&self) -> SmbResult<VolumeInfo> {
        let root = Arc::clone(&self.root);
        let root_dev = self.root_dev;
        spawn_blocking(move || volume::volume_info(&root, root_dev))
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
            .map_err(io_to_smb)
    }

    #[cfg(target_os = "linux")]
    async fn copy_range(
        &self,
        src: &dyn Handle,
        src_offset: u64,
        dst: &dyn Handle,
        dst_offset: u64,
        len: u64,
    ) -> SmbResult<u64> {
        let (src, dst) = local_files(src, dst)?;
        let (copied, stopped) =
            spawn_blocking(move || copy_file_range_loop(&src, src_offset, &dst, dst_offset, len))
                .await
                .map_err(join_to_io)
                .map_err(io_to_smb)?;
        match stopped {
            Some(errno) if copied == 0 => Err(copy_error(errno)),
            _ => Ok(copied),
        }
    }

    #[cfg(target_os = "linux")]
    async fn clone_range(
        &self,
        src: &dyn Handle,
        src_offset: u64,
        dst: &dyn Handle,
        dst_offset: u64,
        len: u64,
    ) -> SmbResult<()> {
        let (src, dst) = local_files(src, dst)?;
        // FICLONERANGE reads a length of 0 as "to the end of the source".
        if len == 0 {
            return Ok(());
        }
        spawn_blocking(move || {
            if let Some(size) = same_file_size(&src, &dst)?
                && dst_offset.saturating_add(len) > size
            {
                return Err(rustix::io::Errno::OPNOTSUPP);
            }
            super::reflink::clone_range(&src, src_offset, &dst, dst_offset, len)
        })
        .await
        .map_err(join_to_io)
        .map_err(io_to_smb)?
        .map_err(clone_error)
    }

    #[cfg(windows)]
    async fn clone_range(
        &self,
        src: &dyn Handle,
        src_offset: u64,
        dst: &dyn Handle,
        dst_offset: u64,
        len: u64,
    ) -> SmbResult<()> {
        let (src, dst) = local_files(src, dst)?;
        if len == 0 {
            return Ok(());
        }
        spawn_blocking(move || {
            super::windows_clone::clone_range(&src, src_offset, &dst, dst_offset, len)
        })
        .await
        .map_err(join_to_io)
        .map_err(io_to_smb)?
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    async fn open_stream(
        &self,
        file: Box<dyn Handle>,
        path: &SmbPath,
        stream: &StreamName,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        let id = file.stat().await.map(|info| info.file_index);
        if let Err(e) = file.close().await {
            debug!(error = %e, path = %path, "backend close failed");
        }
        if self.read_only && writes(&opts) {
            return Err(SmbError::AccessDenied);
        }
        self.stream_place()?
            .open_stream(
                to_rel_path(path),
                file_name_for(path),
                id?,
                stream.clone(),
                opts,
            )
            .await
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    async fn remove_stream(
        &self,
        path: &SmbPath,
        file_index: u64,
        stream: &StreamName,
    ) -> SmbResult<()> {
        if self.read_only {
            return Err(SmbError::AccessDenied);
        }
        self.stream_place()?
            .remove_stream(to_rel_path(path), file_index, stream.clone())
            .await
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    async fn rename_stream(
        &self,
        path: &SmbPath,
        file_index: u64,
        from: Option<&StreamName>,
        to: Option<&StreamName>,
        replace_if_exists: bool,
    ) -> SmbResult<()> {
        if self.read_only {
            return Err(SmbError::AccessDenied);
        }
        let result = self
            .stream_place()?
            .rename_stream(
                to_rel_path(path),
                file_index,
                from.cloned(),
                to.cloned(),
                replace_if_exists,
                #[cfg(target_os = "linux")]
                false,
            )
            .await;
        #[cfg(target_os = "linux")]
        let result = result.and_then(crate::StreamRenameOutcome::into_result);
        result
    }

    #[cfg(target_os = "linux")]
    async fn rename_default_stream(
        &self,
        path: &SmbPath,
        file_index: u64,
        to: &StreamName,
        replace_if_exists: bool,
    ) -> SmbResult<()> {
        self.move_to_named_stream(path, file_index, None, to, replace_if_exists)
            .await?
            .into_result()
    }

    #[cfg(target_os = "linux")]
    async fn rename_named_stream(
        &self,
        path: &SmbPath,
        file_index: u64,
        from: &StreamName,
        to: &StreamName,
        replace_if_exists: bool,
    ) -> SmbResult<crate::StreamRenameOutcome> {
        self.move_to_named_stream(path, file_index, Some(from), to, replace_if_exists)
            .await
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl LocalFsBackend {
    #[cfg(target_os = "linux")]
    async fn move_to_named_stream(
        &self,
        path: &SmbPath,
        file_index: u64,
        from: Option<&StreamName>,
        to: &StreamName,
        replace: bool,
    ) -> SmbResult<crate::StreamRenameOutcome> {
        if self.read_only {
            return Err(SmbError::AccessDenied);
        }
        self.stream_place()?
            .rename_stream(
                to_rel_path(path),
                file_index,
                from.cloned(),
                Some(to.clone()),
                replace,
                true,
            )
            .await
    }

    #[cfg(target_os = "linux")]
    fn stream_place(&self) -> SmbResult<super::streams::Place> {
        Ok(super::streams::Place {
            root: Arc::clone(&self.root),
            root_dev: self.root_dev,
            read_only: self.read_only,
            open: self.streams.clone().ok_or(SmbError::NotSupported)?,
            store: self.store.clone().ok_or(SmbError::NotSupported)?,
        })
    }

    #[cfg(target_os = "macos")]
    fn stream_place(&self) -> SmbResult<super::macos_streams::Place> {
        Ok(super::macos_streams::Place {
            root: Arc::clone(&self.root),
            root_dev: self.root_dev,
            read_only: self.read_only,
            open: self.streams.clone().ok_or(SmbError::NotSupported)?,
        })
    }

    #[cfg(windows)]
    fn stream_place(&self) -> SmbResult<super::windows_streams::Place> {
        Ok(super::windows_streams::Place {
            root: Arc::clone(&self.root),
            root_dev: self.root_dev,
            read_only: self.read_only,
            volume: self.volume.ok_or(SmbError::NotSupported)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Handle
// ---------------------------------------------------------------------------

/// Internal handle variant. `File` carries a `std::fs::File` (after the
/// `Dir` has done the safe open); `Dir` keeps the `Dir` for listing and
/// setting times.
enum LocalHandle {
    File {
        name: String,
        root_dev: Option<u64>,
        file: Arc<LocalFile>,
        read_only: bool,
        /// The share stores extended attributes.
        eas: bool,
        /// The named streams open through the backend.
        #[cfg(target_os = "linux")]
        open: Option<Arc<super::open_streams::OpenStreams>>,
        #[cfg(target_os = "linux")]
        store: Option<Arc<super::streams::Store>>,
    },
    Dir {
        root: Arc<Dir>,
        name: String,
        root_dev: Option<u64>,
        dir_handle: Arc<Dir>,
        #[cfg(target_os = "linux")]
        hidden_name: Option<&'static str>,
        read_only: bool,
        /// The share stores extended attributes.
        eas: bool,
        /// The named streams open through the backend.
        #[cfg(target_os = "linux")]
        open: Option<Arc<super::open_streams::OpenStreams>>,
        #[cfg(target_os = "linux")]
        hub: Option<Arc<super::inotify::Hub>>,
        #[cfg(target_os = "linux")]
        store: Option<Arc<super::streams::Store>>,
        /// Where deleted entries go, which listings of the share root
        /// leave out.
        #[cfg(windows)]
        trash: Arc<super::windows_trash::Trash>,
    },
}

impl LocalHandle {
    /// What the extended attribute calls work on; `NotSupported` when the
    /// share stores none.
    fn ea_target(&self) -> SmbResult<EaTarget> {
        match self {
            LocalHandle::File { eas: false, .. } | LocalHandle::Dir { eas: false, .. } => {
                Err(SmbError::NotSupported)
            }
            LocalHandle::File { file, .. } => Ok(EaTarget::File(Arc::clone(file))),
            LocalHandle::Dir { dir_handle, .. } => Ok(EaTarget::Dir(Arc::clone(dir_handle))),
        }
    }

    /// The named streams open through the backend, on Linux.
    fn open_streams(&self) -> Option<Arc<OpenStreamsOf>> {
        #[cfg(target_os = "linux")]
        {
            let (LocalHandle::File { open, .. } | LocalHandle::Dir { open, .. }) = self;
            open.clone()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// The stream store of the share, which listings leave out.
    #[cfg(target_os = "linux")]
    fn store(&self) -> Option<Arc<super::streams::Store>> {
        let (LocalHandle::File { store, .. } | LocalHandle::Dir { store, .. }) = self;
        store.clone()
    }
}

/// The changes of a watch, without those to entries named `hidden`.
#[cfg(target_os = "linux")]
struct Hiding {
    inner: Box<dyn crate::backend::DirWatch>,
    hidden: &'static str,
}

#[cfg(target_os = "linux")]
#[async_trait]
impl crate::backend::DirWatch for Hiding {
    async fn next(&mut self) -> Option<Vec<crate::backend::DirChange>> {
        use crate::backend::{DirChange, DirChangeKind};
        loop {
            let changes = self.inner.next().await?;
            let hidden = |name: &str| name == self.hidden;
            let kept: Vec<DirChange> = changes
                .into_iter()
                .filter_map(|change| match &change.kind {
                    DirChangeKind::Renamed { from } => match (hidden(from), hidden(&change.name)) {
                        (false, false) => Some(change),
                        (true, false) => Some(DirChange::new(
                            change.name,
                            DirChangeKind::Added,
                            change.is_directory,
                        )),
                        (false, true) => Some(DirChange::new(
                            from.clone(),
                            DirChangeKind::Removed,
                            change.is_directory,
                        )),
                        (true, true) => None,
                    },
                    _ if hidden(&change.name) => None,
                    _ => Some(change),
                })
                .collect();
            if !kept.is_empty() {
                return Some(kept);
            }
        }
    }
}

pub(super) fn file_name_for(path: &SmbPath) -> String {
    path.file_name().unwrap_or("").to_string()
}

#[async_trait]
impl Handle for LocalHandle {
    async fn read(&self, offset: u64, len: u32) -> SmbResult<Bytes> {
        match self {
            LocalHandle::File { file, .. } => {
                let file = Arc::clone(file);
                let n = len as usize;
                let bytes = spawn_blocking(move || -> io::Result<Bytes> {
                    let mut buf = vec![0u8; n];
                    let read = read_at(&file, &mut buf, offset)?;
                    buf.truncate(read);
                    Ok(Bytes::from(buf))
                })
                .await
                .map_err(join_to_io)
                .map_err(io_to_smb)?
                .map_err(io_to_smb)?;
                Ok(bytes)
            }
            LocalHandle::Dir { .. } => Err(SmbError::IsDirectory),
        }
    }

    async fn write(&self, offset: u64, data: &[u8]) -> SmbResult<u32> {
        self.write_owned(offset, data.to_vec()).await
    }

    async fn write_owned(&self, offset: u64, data: Vec<u8>) -> SmbResult<u32> {
        match self {
            LocalHandle::File {
                file, read_only, ..
            } => {
                if *read_only {
                    return Err(SmbError::AccessDenied);
                }
                let file = Arc::clone(file);
                let written = spawn_blocking(move || write_at(&file, &data, offset))
                    .await
                    .map_err(join_to_io)
                    .map_err(io_to_smb)?
                    .map_err(io_to_smb)?;
                Ok(u32::try_from(written).unwrap_or(u32::MAX))
            }
            LocalHandle::Dir { .. } => Err(SmbError::IsDirectory),
        }
    }

    async fn flush(&self) -> SmbResult<()> {
        match self {
            LocalHandle::File { file, .. } => {
                let file = Arc::clone(file);
                spawn_blocking(move || file.sync_data())
                    .await
                    .map_err(join_to_io)
                    .map_err(io_to_smb)?
                    .map_err(io_to_smb)
            }
            // Flushing a directory is a no-op in SMB semantics.
            LocalHandle::Dir { .. } => Ok(()),
        }
    }

    async fn file_size(&self) -> SmbResult<u64> {
        let metadata = match self {
            LocalHandle::File { file, .. } => {
                let file = Arc::clone(file);
                spawn_blocking(move || Metadata::from_file(&file))
            }
            LocalHandle::Dir { dir_handle, .. } => {
                let dir = Arc::clone(dir_handle);
                spawn_blocking(move || dir.dir_metadata())
            }
        };
        let md = metadata
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
            .map_err(io_to_smb)?;
        Ok(file_size_from_metadata(&md))
    }

    async fn stat(&self) -> SmbResult<FileInfo> {
        match self {
            LocalHandle::File {
                file,
                name,
                root_dev,
                eas,
                ..
            } => {
                let file = Arc::clone(file);
                let name = name.clone();
                let (root_dev, eas) = (*root_dev, *eas);
                spawn_blocking(move || -> io::Result<FileInfo> {
                    let md = Metadata::from_file(&file)?;
                    let mut info = file_info_from_metadata(name, &md, root_dev);
                    if eas {
                        info.ea_size = host_ea_size(&file);
                    }
                    Ok(info)
                })
                .await
                .map_err(join_to_io)
                .map_err(io_to_smb)?
                .map_err(io_to_smb)
            }
            LocalHandle::Dir {
                dir_handle,
                name,
                root_dev,
                eas,
                ..
            } => {
                let dir_handle = Arc::clone(dir_handle);
                let name = name.clone();
                let (root_dev, eas) = (*root_dev, *eas);
                spawn_blocking(move || -> io::Result<FileInfo> {
                    let md = dir_handle.dir_metadata()?;
                    let mut info = file_info_from_metadata(name, &md, root_dev);
                    if eas {
                        info.ea_size = dir_ea_size(&dir_handle);
                    }
                    Ok(info)
                })
                .await
                .map_err(join_to_io)
                .map_err(io_to_smb)?
                .map_err(io_to_smb)
            }
        }
    }

    async fn set_times(&self, times: FileTimes) -> SmbResult<()> {
        let host_times = host_file_times(times);
        match self {
            LocalHandle::File {
                file, read_only, ..
            } => {
                if *read_only {
                    return Err(SmbError::AccessDenied);
                }
                let file = Arc::clone(file);
                spawn_blocking(move || file.set_times(host_times))
                    .await
                    .map_err(join_to_io)
                    .map_err(io_to_smb)?
                    .map_err(io_to_smb)
            }
            LocalHandle::Dir { dir_handle, .. } => {
                let dir_handle = Arc::clone(dir_handle);
                spawn_blocking(move || dir_as_file(&dir_handle)?.set_times(host_times))
                    .await
                    .map_err(join_to_io)
                    .map_err(io_to_smb)?
                    .map_err(io_to_smb)
            }
        }
    }

    async fn set_attributes(&self, attributes: u32) -> SmbResult<()> {
        let set = match self {
            LocalHandle::File {
                file, read_only, ..
            } => {
                if *read_only {
                    return Err(SmbError::AccessDenied);
                }
                let file = Arc::clone(file);
                spawn_blocking(move || set_host_attributes(&file, attributes, false))
            }
            LocalHandle::Dir {
                dir_handle,
                read_only,
                ..
            } => {
                if *read_only {
                    return Err(SmbError::AccessDenied);
                }
                if cfg!(unix) {
                    return Ok(());
                }
                let dir_handle = Arc::clone(dir_handle);
                spawn_blocking(move || {
                    set_host_attributes(&dir_as_file(&dir_handle)?, attributes, true)
                })
            }
        };
        set.await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
            .map_err(io_to_smb)
    }

    async fn truncate(&self, len: u64) -> SmbResult<()> {
        match self {
            LocalHandle::File {
                file, read_only, ..
            } => {
                if *read_only {
                    return Err(SmbError::AccessDenied);
                }
                let file = Arc::clone(file);
                spawn_blocking(move || file.set_len(len))
                    .await
                    .map_err(join_to_io)
                    .map_err(io_to_smb)?
                    .map_err(io_to_smb)
            }
            // Protocol layer rejects truncate on dir handles before this; if
            // it ever reaches us, surface as NotSupported.
            LocalHandle::Dir { .. } => Err(SmbError::NotSupported),
        }
    }

    async fn list_dir(&self, pattern: Option<&str>) -> SmbResult<Vec<SmbDirEntry>> {
        self.list_dir_sized(pattern, true).await
    }

    async fn list_dir_sized(
        &self,
        pattern: Option<&str>,
        ea_size: bool,
    ) -> SmbResult<Vec<SmbDirEntry>> {
        match self {
            LocalHandle::File { .. } => Err(SmbError::NotADirectory),
            LocalHandle::Dir {
                dir_handle,
                root_dev,
                root,
                eas,
                #[cfg(windows)]
                trash,
                #[cfg(target_os = "linux")]
                hidden_name,
                ..
            } => {
                let dir_handle = Arc::clone(dir_handle);
                let root = Arc::clone(root);
                let (root_dev, eas) = (*root_dev, *eas && ea_size);
                let pat = pattern.map(|s| s.to_owned());
                #[cfg(all(test, unix))]
                let before_stat = tests::BEFORE_STAT.try_with(Arc::clone).ok();
                #[cfg(target_os = "linux")]
                let (store, hidden_name) = (self.store(), *hidden_name);
                #[cfg(windows)]
                let trash = Arc::clone(trash);
                spawn_blocking(move || {
                    #[cfg(target_os = "linux")]
                    let listed = ListedDir::new(&dir_handle, &root, store.as_deref(), hidden_name)?;
                    #[cfg(not(target_os = "linux"))]
                    let listed = ListedDir {
                        dir: &dir_handle,
                        root: &root,
                        hidden: None,
                        #[cfg(windows)]
                        hidden_name: trash.hidden_in(&dir_handle),
                        #[cfg(not(windows))]
                        hidden_name: None,
                    };
                    list_entries(
                        &listed,
                        pat.as_deref(),
                        root_dev,
                        eas,
                        #[cfg(all(test, unix))]
                        before_stat,
                    )
                })
                .await
                .map_err(join_to_io)
                .map_err(io_to_smb)?
                .map_err(io_to_smb)
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn watch(&self) -> SmbResult<Option<Box<dyn crate::backend::DirWatch>>> {
        match self {
            LocalHandle::Dir {
                dir_handle,
                hub: Some(hub),
                hidden_name,
                ..
            } => {
                let watch = hub.watch(&**dir_handle);
                Ok(match (watch, *hidden_name) {
                    (Some(watch), Some(hidden)) => Some(Box::new(Hiding {
                        inner: watch,
                        hidden,
                    })),
                    (watch, _) => watch,
                })
            }
            _ => Ok(None),
        }
    }

    async fn close(self: Box<Self>) -> SmbResult<()> {
        // Drop is sufficient: closing the underlying handle is what the OS
        // does when the last `Arc` ref goes away. No flush here: SMB CLOSE
        // does not imply fsync.
        Ok(())
    }

    /// The host link count of a file. A directory reports one link, as it
    /// has one name, or none once it has been removed.
    async fn link_count(&self) -> SmbResult<u32> {
        let md = match self {
            LocalHandle::File { file, .. } => {
                let file = Arc::clone(file);
                spawn_blocking(move || Metadata::from_file(&file)).await
            }
            LocalHandle::Dir { dir_handle, .. } => {
                let dir_handle = Arc::clone(dir_handle);
                spawn_blocking(move || dir_handle.dir_metadata()).await
            }
        }
        .map_err(join_to_io)
        .map_err(io_to_smb)?
        .map_err(io_to_smb)?;
        let links = link_count(&md).map_or(1, |n| u32::try_from(n).unwrap_or(u32::MAX));
        Ok(if md.is_dir() { links.min(1) } else { links })
    }

    async fn dir_is_empty(&self) -> SmbResult<bool> {
        match self {
            LocalHandle::File { .. } => Err(SmbError::NotADirectory),
            LocalHandle::Dir { dir_handle, .. } => {
                let dir_handle = Arc::clone(dir_handle);
                spawn_blocking(move || dir_is_empty(&dir_handle))
                    .await
                    .map_err(join_to_io)
                    .map_err(io_to_smb)?
                    .map_err(io_to_smb)
            }
        }
    }

    async fn eas(&self) -> SmbResult<Vec<crate::Ea>> {
        let target = self.ea_target()?;
        spawn_blocking(move || host_eas(&*target.file()?))
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
            .map_err(io_to_smb)
    }

    async fn set_eas(&self, eas: &[crate::Ea]) -> SmbResult<()> {
        let (LocalHandle::File { read_only, .. } | LocalHandle::Dir { read_only, .. }) = self;
        if *read_only {
            return Err(SmbError::AccessDenied);
        }
        let target = self.ea_target()?;
        let open = self.open_streams();
        let eas = eas.to_vec();
        spawn_blocking(move || {
            let file = target.file().map_err(io_to_smb)?;
            host_set_eas(&file, &eas, open.as_ref())
        })
        .await
        .map_err(join_to_io)
        .map_err(io_to_smb)?
    }

    #[cfg(target_os = "linux")]
    async fn streams_for_overwrite(&self) -> SmbResult<Vec<crate::stream::StreamInfo>> {
        let Self::File {
            file,
            store: Some(store),
            open: Some(open),
            ..
        } = self
        else {
            return self.streams().await;
        };
        let (file, store, open) = (Arc::clone(file), Arc::clone(store), Arc::clone(open));
        spawn_blocking(move || super::streams::list_for_overwrite(&file, &store, &open))
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?
    }

    #[cfg(target_os = "linux")]
    async fn streams(&self) -> SmbResult<Vec<crate::stream::StreamInfo>> {
        let listed = match self {
            LocalHandle::File {
                file,
                store: Some(store),
                ..
            } => {
                let (file, store) = (Arc::clone(file), Arc::clone(store));
                spawn_blocking(move || super::streams::list_smb(&file, &store)).await
            }
            LocalHandle::Dir {
                dir_handle,
                store: Some(store),
                ..
            } => {
                let (dir_handle, store) = (Arc::clone(dir_handle), Arc::clone(store));
                spawn_blocking(move || {
                    let fd = dir_as_file(&dir_handle).map_err(io_to_smb)?;
                    super::streams::list_smb(&fd, &store)
                })
                .await
            }
            _ => return Ok(Vec::new()),
        };
        listed.map_err(join_to_io).map_err(io_to_smb)?
    }

    #[cfg(any(target_os = "macos", windows))]
    async fn streams(&self) -> SmbResult<Vec<crate::stream::StreamInfo>> {
        #[cfg(target_os = "macos")]
        use super::macos_streams::list_smb;
        #[cfg(windows)]
        use super::windows_streams::list_smb;
        match self {
            LocalHandle::File { file, .. } => {
                let file = Arc::clone(file);
                spawn_blocking(move || list_smb(&file)).await
            }
            LocalHandle::Dir { dir_handle, .. } => {
                let dir_handle = Arc::clone(dir_handle);
                spawn_blocking(move || {
                    let fd = dir_as_file(&dir_handle).map_err(io_to_smb)?;
                    list_smb(&fd)
                })
                .await
            }
        }
        .map_err(join_to_io)
        .map_err(io_to_smb)?
    }

    /// Read streams on the opened entry, following links within the share.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    async fn peek_streams(
        &self,
        entries: &[(&str, &[(StreamName, u32)])],
    ) -> SmbResult<Vec<Vec<Option<(u64, Bytes)>>>> {
        let LocalHandle::Dir {
            dir_handle,
            root,
            #[cfg(target_os = "linux")]
            hidden_name,
            ..
        } = self
        else {
            return Err(SmbError::NotADirectory);
        };
        let dir = Arc::clone(dir_handle);
        let root = Arc::clone(root);
        let entries: Vec<_> = entries
            .iter()
            .map(|&(name, streams)| (name.to_owned(), streams.to_vec()))
            .collect();
        #[cfg(target_os = "linux")]
        let peek = {
            let (open, store) = self
                .open_streams()
                .zip(self.store())
                .ok_or(SmbError::NotSupported)?;
            let hidden_name = *hidden_name;
            move || {
                let listed = ListedDir::new(&dir, &root, Some(&store), hidden_name)?;
                Ok(super::streams::peek_entries(
                    &listed, &open, &store, &entries,
                ))
            }
        };
        #[cfg(target_os = "macos")]
        let peek = move || {
            let listed = ListedDir {
                dir: &dir,
                root: &root,
                hidden: None,
                hidden_name: None,
            };
            super::macos_streams::peek_entries(&listed, &entries)
        };
        #[cfg(windows)]
        let peek = move || match dir.pin_for_listing(&root) {
            Ok(held) => super::windows_streams::peek_entries(&held, &entries),
            Err(e) => {
                debug!(error = %e, "streams of listed entries not read");
                entries
                    .iter()
                    .map(|(_, streams)| vec![None; streams.len()])
                    .collect()
            }
        };
        let result = spawn_blocking(peek)
            .await
            .map_err(join_to_io)
            .map_err(io_to_smb)?;
        #[cfg(target_os = "linux")]
        let result = result.map_err(io_to_smb)?;
        Ok(result)
    }

    fn as_any(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        Some(self)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::backend::{OpenIntent, OpenOptions};
    use crate::path::SmbPath;
    use tempfile::tempdir;

    fn p(s: &str) -> SmbPath {
        s.parse::<SmbPath>().unwrap()
    }

    fn opts_create() -> OpenOptions {
        OpenOptions {
            read: true,
            write: true,
            write_attributes: true,
            intent: OpenIntent::Create,
            directory: false,
            non_directory: false,
            delete_on_close: false,
        }
    }

    fn opts_open_rw() -> OpenOptions {
        OpenOptions {
            read: true,
            write: true,
            write_attributes: true,
            intent: OpenIntent::Open,
            directory: false,
            non_directory: false,
            delete_on_close: false,
        }
    }

    fn opts_open_ro() -> OpenOptions {
        OpenOptions {
            read: true,
            write: false,
            write_attributes: false,
            intent: OpenIntent::Open,
            directory: false,
            non_directory: false,
            delete_on_close: false,
        }
    }

    fn opts_open_dir() -> OpenOptions {
        OpenOptions {
            read: true,
            write: false,
            write_attributes: false,
            intent: OpenIntent::Open,
            directory: true,
            non_directory: false,
            delete_on_close: false,
        }
    }

    /// Opens the existing file `name` of `backend` for reading and writing.
    #[cfg(any(target_os = "linux", windows))]
    async fn open(backend: &LocalFsBackend, name: &str) -> Box<dyn Handle> {
        backend.open(&p(name), opts_open_rw()).await.unwrap().0
    }

    /// Opens the existing file `name` of `backend` for reading.
    #[cfg(any(target_os = "linux", windows))]
    async fn open_ro(backend: &LocalFsBackend, name: &str) -> Box<dyn Handle> {
        backend.open(&p(name), opts_open_ro()).await.unwrap().0
    }

    /// The root directory of `backend`, and a file of another backend.
    #[cfg(any(target_os = "linux", windows))]
    async fn dir_and_foreign(backend: &LocalFsBackend) -> (Box<dyn Handle>, Box<dyn Handle>) {
        use crate::tests::memfs::MemFsBackend;

        let dir = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;
        let memory = MemFsBackend::new().with_file("m", &[0; 8192]);
        let foreign = memory.open(&p("m"), opts_open_rw()).await.unwrap().0;
        (dir, foreign)
    }

    #[tokio::test]
    async fn file_size_follows_the_open_handle() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        let (file, _) = backend.open(&p("f"), opts_create()).await.unwrap();
        file.write(0, b"data").await.unwrap();
        std::fs::rename(td.path().join("f"), td.path().join("moved")).unwrap();
        std::fs::write(td.path().join("f"), b"replacement").unwrap();
        assert_eq!(dir.file_size().await.unwrap(), 0);
        assert_eq!(file.file_size().await.unwrap(), 4);
        file.truncate(2).await.unwrap();
        assert_eq!(file.file_size().await.unwrap(), 2);

        if backend.capabilities().named_streams {
            let (stream, _) = backend
                .open_stream(file, &p("moved"), &"label".parse().unwrap(), opts_create())
                .await
                .unwrap();
            stream.write(0, b"value").await.unwrap();
            assert_eq!(stream.file_size().await.unwrap(), 5);
            stream.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn create_write_read_stat_close() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();

        // Create
        let h = backend
            .open(&p("hello.txt"), opts_create())
            .await
            .unwrap()
            .0;
        let n = h.write(0, b"hello world").await.unwrap();
        assert_eq!(n, 11);
        h.flush().await.unwrap();

        // Stat
        let info = h.stat().await.unwrap();
        assert_eq!(info.name, "hello.txt");
        assert_eq!(info.end_of_file, 11);
        assert!(!info.is_directory);
        assert!(info.last_write_time > 0);
        h.close().await.unwrap();

        // Reopen for read
        let h2 = backend
            .open(&p("hello.txt"), opts_open_ro())
            .await
            .unwrap()
            .0;
        let bytes = h2.read(0, 1024).await.unwrap();
        assert_eq!(&bytes[..], b"hello world");

        // Short-read past EOF returns truncated
        let bytes = h2.read(6, 1024).await.unwrap();
        assert_eq!(&bytes[..], b"world");

        // Read past EOF returns empty
        let bytes = h2.read(100, 1024).await.unwrap();
        assert!(bytes.is_empty());
        h2.close().await.unwrap();
    }

    #[tokio::test]
    async fn list_dir_finds_created_file() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let h = backend.open(&p("a.txt"), opts_create()).await.unwrap().0;
        h.close().await.unwrap();

        let dir_h = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;
        let entries = dir_h.list_dir(None).await.unwrap();
        assert!(entries.iter().any(|e| e.info.name == "a.txt"));
        dir_h.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_rejects_writes() {
        let td = tempdir().unwrap();
        // Pre-create a file via a writable backend so we have something to
        // attempt to open RW.
        {
            let writable = LocalFsBackend::new(td.path()).unwrap();
            let h = writable.open(&p("x.txt"), opts_create()).await.unwrap().0;
            h.close().await.unwrap();
        }

        let backend = LocalFsBackend::new(td.path()).unwrap().read_only();
        assert!(backend.capabilities().is_read_only);

        // RW open should be rejected.
        let err = backend
            .open(&p("x.txt"), opts_open_rw())
            .await
            .err()
            .unwrap();
        assert!(matches!(err, SmbError::AccessDenied));

        // Create should be rejected.
        let err = backend
            .open(&p("y.txt"), opts_create())
            .await
            .err()
            .unwrap();
        assert!(matches!(err, SmbError::AccessDenied));

        // Pure read open is fine; writes through it are rejected.
        let h = backend.open(&p("x.txt"), opts_open_ro()).await.unwrap().0;
        assert!(matches!(
            h.write(0, b"x").await,
            Err(SmbError::AccessDenied)
        ));
        h.close().await.unwrap();

        // unlink rejected.
        let err = backend.unlink(&p("x.txt")).await.err().unwrap();
        assert!(matches!(err, SmbError::AccessDenied));
    }

    #[cfg(unix)]
    #[test]
    fn sticky_directories_allow_root_and_either_owner() {
        assert!(sticky_allows_delete(0, 1, Some(2)));
        assert!(sticky_allows_delete(1, 1, Some(2)));
        assert!(sticky_allows_delete(2, 1, Some(2)));
        assert!(!sticky_allows_delete(3, 1, Some(2)));
        assert!(sticky_allows_delete(3, 1, None));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn can_delete_checks_the_parent_of_the_link() {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::{PermissionsExt, symlink};

        if rustix::process::geteuid().is_root() {
            return;
        }
        let td = tempdir().unwrap();
        let dir = td.path().join("dir");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("file"), b"keep").unwrap();
        symlink("dir/file", td.path().join("outside")).unwrap();
        symlink("../outside", dir.join("inside")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        assert!(matches!(
            backend.can_delete(&SmbPath::root()).await,
            Err(SmbError::AccessDenied)
        ));
        for mode in [0o555, 0o666] {
            set_permissions(&dir, Permissions::from_mode(mode)).unwrap();
            for name in ["dir/file", "dir/inside", "dir/new"] {
                let result = backend.can_delete(&p(name)).await;
                assert!(matches!(result, Err(SmbError::AccessDenied)), "{name}");
            }
            backend.can_delete(&p("outside")).await.unwrap();
        }
        set_permissions(&dir, Permissions::from_mode(0o1777)).unwrap();
        for name in ["dir/file", "dir/inside", "dir/new"] {
            backend.can_delete(&p(name)).await.unwrap();
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn can_delete_of_the_base_file_does_not_gate_stream_deletion() {
        use crate::tests::streams::delete_pair;
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        if rustix::process::geteuid().is_root() || !backend.capabilities().named_streams {
            return;
        }
        let dir = td.path().join("dir");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("file"), b"keep").unwrap();
        let path = p("dir/file");
        for name in ["one", "two"] {
            let (base, _) = backend.open(&path, opts_open_rw()).await.unwrap();
            let (stream, _) = backend
                .open_stream(base, &path, &name.parse().unwrap(), opts_create())
                .await
                .unwrap();
            stream.close().await.unwrap();
        }
        let (base, _) = backend.open(&path, opts_open_ro()).await.unwrap();
        assert_eq!(base.streams().await.unwrap().len(), 2);
        set_permissions(&dir, Permissions::from_mode(0o555)).unwrap();
        let check = backend.can_delete(&path).await;
        let statuses = delete_pair(backend, r"dir\file:one", r"dir\file:two").await;
        set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(check, Err(SmbError::AccessDenied)));
        assert_eq!(statuses, [0, 0]);
        assert!(base.streams().await.unwrap().is_empty());
        base.close().await.unwrap();
        assert_eq!(std::fs::read(dir.join("file")).unwrap(), b"keep");
    }

    #[tokio::test]
    async fn unlink_file_then_nonempty_dir_errors() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();

        // Create & remove a file.
        let h = backend
            .open(&p("doomed.txt"), opts_create())
            .await
            .unwrap()
            .0;
        h.close().await.unwrap();
        backend.unlink(&p("doomed.txt")).await.unwrap();
        assert!(matches!(
            backend.unlink(&p("doomed.txt")).await.err().unwrap(),
            SmbError::NotFound
        ));

        // Create a non-empty directory; unlink should fail with NotEmpty.
        std::fs::create_dir(td.path().join("dir1")).unwrap();
        std::fs::write(td.path().join("dir1").join("inside"), b"x").unwrap();

        let err = backend.unlink(&p("dir1")).await.err().unwrap();
        assert!(
            matches!(err, SmbError::NotEmpty),
            "expected NotEmpty, got {err:?}"
        );

        // Empty it and retry.
        std::fs::remove_file(td.path().join("dir1").join("inside")).unwrap();
        backend.unlink(&p("dir1")).await.unwrap();
    }

    #[tokio::test]
    async fn rename_within_root() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();

        let h = backend.open(&p("old.txt"), opts_create()).await.unwrap().0;
        h.write(0, b"data").await.unwrap();
        h.close().await.unwrap();

        backend
            .rename(&p("old.txt"), &p("new.txt"), false)
            .await
            .unwrap();
        assert!(td.path().join("new.txt").exists());
        assert!(!td.path().join("old.txt").exists());

        // Renaming over an existing target should fail.
        let h = backend
            .open(&p("other.txt"), opts_create())
            .await
            .unwrap()
            .0;
        h.close().await.unwrap();
        let err = backend
            .rename(&p("other.txt"), &p("new.txt"), false)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, SmbError::Exists), "got {err:?}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[tokio::test]
    async fn noreplace_rename_preserves_concurrent_host_file() {
        let td = tempdir().unwrap();
        let from = td.path().join("from");
        let to = td.path().join("to");
        std::fs::write(&from, "source").unwrap();
        let backend = LocalFsBackend::new(td.path())
            .unwrap()
            .after_locate(move || {
                std::fs::write(&to, "host-file").unwrap();
            });

        let result = backend.rename(&p("from"), &p("to"), false).await;
        let contents = std::fs::read_to_string(td.path().join("to")).unwrap();
        assert_eq!(contents, "host-file", "rename returned {result:?}");
        assert_eq!(std::fs::read_to_string(from).unwrap(), "source");
        assert!(matches!(result, Err(SmbError::Exists)), "got {result:?}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn noreplace_rename_between_directories_without_a_stream_store() {
        let td = tempdir().unwrap();
        let root = td.path();
        std::fs::create_dir(root.join("a")).unwrap();
        std::fs::create_dir(root.join("b")).unwrap();
        std::fs::write(root.join("a/from"), "source").unwrap();
        let mut backend = LocalFsBackend::new(root).unwrap();
        backend.store = None;

        backend
            .rename(&p(r"a\from"), &p(r"b\to"), false)
            .await
            .unwrap();
        assert_eq!(std::fs::read(root.join("b/to")).unwrap(), b"source");
        assert!(!root.join("a/from").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn noreplace_rename_falls_back_only_when_unsupported() {
        use rustix::io::Errno;

        for err in [Errno::NOSYS, Errno::INVAL] {
            let error =
                rename_with_fallback(Err(err), || Err(io::ErrorKind::PermissionDenied.into()))
                    .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
        for err in [Errno::EXIST, Errno::ACCESS, Errno::OPNOTSUPP] {
            let error = rename_with_fallback(Err(err), || panic!("unexpected fallback for {err}"))
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(err.raw_os_error()));
        }
    }

    #[tokio::test]
    async fn rename_onto_itself_is_not_a_collision() {
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("doc.txt"), b"old").unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        backend
            .rename(&p("doc.txt"), &p("doc.txt"), false)
            .await
            .unwrap();
        assert_eq!(std::fs::read(td.path().join("doc.txt")).unwrap(), b"old");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_sibling_link_does_not_prove_an_alias_is_a_stored_name() {
        let td = tempdir().unwrap();
        let dir = Dir::open_ambient_dir(td.path(), ambient_authority()).unwrap();
        std::fs::write(td.path().join("f"), b"data").unwrap();
        std::fs::hard_link(td.path().join("f"), td.path().join("sibling")).unwrap();
        let md = dir.metadata("f").unwrap();
        assert!(!distinct_links(&dir, "f".as_ref(), "F".as_ref(), &md).unwrap());
        assert!(distinct_links(&dir, "f".as_ref(), "sibling".as_ref(), &md).unwrap());
        assert!(distinct_links(&dir, "f".as_ref(), "SIBLING".as_ref(), &md).unwrap());
        assert!(distinct_links(&dir, "F".as_ref(), "unknown".as_ref(), &md).is_err());
        std::fs::hard_link(td.path().join("f"), td.path().join("\u{e9}")).unwrap();
        assert!(distinct_links(&dir, "F".as_ref(), "e\u{301}".as_ref(), &md).unwrap());
        assert!(!distinct_links(&dir, "\u{e9}".as_ref(), "e\u{301}".as_ref(), &md).unwrap());
    }

    #[cfg(target_os = "linux")]
    async fn folded_link_rename(stored: &str, target: &str) {
        use rustix::fs::{IFlags, ioctl_getflags, ioctl_setflags};
        use std::fs;

        let td = tempdir().unwrap();
        let dir = td.path().join("d");
        fs::create_dir(&dir).unwrap();
        let fd = fs::File::open(&dir).unwrap();
        let Ok(flags) = ioctl_getflags(&fd) else {
            return;
        };
        if ioctl_setflags(&fd, flags | IFlags::from_bits_retain(0x4000_0000)).is_err() {
            return;
        }
        let backend = LocalFsBackend::new(td.path()).unwrap();
        assert!(backend.case_sensitive);
        fs::write(dir.join(stored), b"data").unwrap();
        fs::hard_link(dir.join(stored), dir.join("sibling")).unwrap();
        assert_eq!(fs::read(dir.join(target)).unwrap(), b"data");
        let from = p(&format!("d/{stored}"));
        let to = p(&format!("d/{target}"));
        let outcome = backend.rename_entry(&from, &to, true).await.unwrap();
        assert!(dir.join(stored).exists(), "rename removed {stored}");
        assert_eq!(outcome, RenameOutcome::Moved);
        assert_eq!(fs::read(dir.join(target)).unwrap(), b"data");
        let sibling = p("d/SIBLING");
        assert!(matches!(
            backend.rename_entry(&sibling, &to, false).await,
            Err(SmbError::Exists)
        ));
        assert!(matches!(
            backend.rename_entry(&from, &sibling, false).await,
            Err(SmbError::Exists)
        ));
        assert_eq!(
            backend.rename_entry(&from, &sibling, true).await.unwrap(),
            RenameOutcome::KeptDestination
        );
        assert!(!dir.join(stored).exists());
        assert_eq!(fs::read(dir.join("sibling")).unwrap(), b"data");
        fs::hard_link(dir.join("sibling"), dir.join(stored)).unwrap();
        assert_eq!(
            backend.rename_entry(&sibling, &to, true).await.unwrap(),
            RenameOutcome::KeptDestination
        );
        assert!(!dir.join("sibling").exists());
        assert_eq!(fs::read(dir.join(stored)).unwrap(), b"data");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn folded_link_keeps_a_case_alias() {
        folded_link_rename("f", "F").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn folded_link_keeps_a_normalization_alias() {
        folded_link_rename("\u{e9}", "e\u{301}").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rename_between_hard_links_follows_collision_rules() {
        let td = tempdir().unwrap();
        let root = td.path();
        std::fs::write(root.join("a.txt"), b"data").unwrap();
        std::fs::hard_link(root.join("a.txt"), root.join("b.txt")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();

        let err = backend
            .rename(&p("a.txt"), &p("b.txt"), false)
            .await
            .unwrap_err();
        assert!(matches!(err, SmbError::Exists), "got {err:?}");
        assert!(root.join("a.txt").exists());

        backend
            .rename(&p("a.txt"), &p("b.txt"), true)
            .await
            .unwrap();
        assert!(!root.join("a.txt").exists());
        assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"data");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_over_target_and_hardlink_alias_preserve_data() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let td = tempdir().unwrap();
        let root = td.path();
        let target = root.join("target");
        fs::write(&target, b"original").unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        for (link, referent) in [("link", "target"), ("sub/link", "../target")] {
            let path = root.join(link);
            symlink(referent, &path).unwrap();
            assert!(matches!(
                backend.rename(&p(link), &p("target"), false).await,
                Err(SmbError::Exists)
            ));
            assert_eq!(fs::read_link(&path).unwrap(), Path::new(referent));
            assert_eq!(fs::read(&target).unwrap(), b"original");

            backend.rename(&p(link), &p("target"), true).await.unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"original");
            assert!(target.symlink_metadata().unwrap().is_file());
            assert_eq!(
                path.symlink_metadata().unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        }

        let dir = root.join("dir");
        fs::create_dir(&dir).unwrap();
        symlink("dir", root.join("alias")).unwrap();
        symlink("../target", dir.join("link")).unwrap();
        backend
            .rename(&p(r"alias\link"), &p(r"dir\link"), true)
            .await
            .unwrap();
        assert_eq!(
            fs::read_link(dir.join("link")).unwrap(),
            Path::new("../target")
        );
        assert_eq!(fs::read(dir.join("link")).unwrap(), b"original");

        fs::write(dir.join("f"), b"shared").unwrap();
        fs::hard_link(dir.join("f"), dir.join("g")).unwrap();
        for (from, to) in [(r"alias\f", r"dir\f"), (r"dir\f", r"alias\f")] {
            backend.rename(&p(from), &p(to), true).await.unwrap();
            assert_eq!(fs::read(dir.join("f")).unwrap(), b"shared");
            assert_eq!(fs::read(dir.join("g")).unwrap(), b"shared");
        }

        fs::hard_link(dir.join("f"), root.join("sub/f")).unwrap();
        backend
            .rename(&p(r"sub\f"), &p(r"alias\f"), true)
            .await
            .unwrap();
        assert!(!root.join("sub/f").exists());
        backend
            .rename(&p(r"dir\f"), &p(r"dir\F"), true)
            .await
            .unwrap();
        assert!(
            fs::read_dir(&dir)
                .unwrap()
                .any(|e| e.unwrap().file_name() == "F")
        );
        assert_eq!(fs::read(dir.join("F")).unwrap(), b"shared");
        assert_eq!(fs::read(dir.join("g")).unwrap(), b"shared");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rename_refuses_an_inaccessible_symlink_target() {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};

        if rustix::process::geteuid().is_root() {
            return;
        }
        let td = tempdir().unwrap();
        let root = td.path();
        let dir = root.join("dir");
        fs::create_dir(&dir).unwrap();
        fs::write(root.join("file"), b"secret").unwrap();
        symlink("../file", dir.join("forward")).unwrap();
        symlink("dir/forward", root.join("src")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        let result = backend.rename(&p("src"), &p("file"), true).await;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(result, Err(SmbError::AccessDenied)), "{result:?}");
        assert!(root.join("src").is_symlink());
        assert_eq!(fs::read(root.join("src")).unwrap(), b"secret");
        assert_eq!(fs::read(root.join("file")).unwrap(), b"secret");
        backend.rename(&p("src"), &p("file"), true).await.unwrap();
        assert!(!root.join("src").is_symlink());
        assert_eq!(fs::read(root.join("file")).unwrap(), b"secret");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn rename_replaces_a_dangling_file_symlink() {
        use std::fs;
        use std::os::windows::fs::symlink_file;

        let td = tempdir().unwrap();
        let root = td.path();
        fs::write(root.join("file"), b"data").unwrap();
        symlink_file("file", root.join("src")).unwrap();
        symlink_file("missing", root.join("dst")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        backend.rename(&p("src"), &p("dst"), true).await.unwrap();
        assert!(!root.join("src").is_symlink());
        assert!(root.join("dst").is_symlink());
        assert_eq!(fs::read(root.join("dst")).unwrap(), b"data");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rename_compares_symlink_targets_within_the_share() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let td = tempdir().unwrap();
        let root = td.path().join("share");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("file"), b"data").unwrap();
        fs::hard_link(root.join("file"), root.join("other")).unwrap();
        fs::hard_link(root.join("file"), td.path().join("outside")).unwrap();
        let backend = LocalFsBackend::new(&root).unwrap();
        let src = root.join("src");
        let dst = root.join("dst");
        symlink("file", &src).unwrap();
        symlink("other", &dst).unwrap();
        backend.rename(&p("src"), &p("dst"), true).await.unwrap();
        assert!(!src.is_symlink());
        assert_eq!(fs::read_link(&dst).unwrap(), Path::new("other"));
        assert_eq!(fs::read(&dst).unwrap(), b"data");

        fs::write(root.join("different"), b"new").unwrap();
        for target in ["different", "missing", "../outside"] {
            symlink(target, &src).unwrap();
            fs::remove_file(&dst).unwrap();
            fs::hard_link(root.join("file"), &dst).unwrap();
            backend.rename(&p("src"), &p("dst"), true).await.unwrap();
            assert!(!src.is_symlink());
            assert_eq!(fs::read_link(&dst).unwrap(), Path::new(target));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn resolution_retries_one_changed_parent_and_discards_the_old_walk() {
        use std::os::unix::fs::{MetadataExt, symlink};
        use std::sync::atomic::{AtomicUsize, Ordering};

        if !crate::tests::util::alone_in_child(
            module_path!(),
            "resolution_retries_one_changed_parent_and_discards_the_old_walk",
        ) {
            return;
        }
        for changes in [1, 2] {
            let td = tempdir().unwrap();
            let root = td.path();
            std::fs::create_dir_all(root.join("dir/sub")).unwrap();
            std::fs::create_dir(root.join("other")).unwrap();
            symlink("..", root.join("dir/sub/up")).unwrap();
            let backend = LocalFsBackend::new(root).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&calls);
            let sub = root.join("dir/sub");
            let other = root.join("other");
            *lock_hook() = Some(Box::new(move || {
                let n = count.fetch_add(1, Ordering::SeqCst);
                if n < changes {
                    std::fs::rename(&sub, other.join(n.to_string())).unwrap();
                    std::fs::create_dir(&sub).unwrap();
                    symlink("..", sub.join("up")).unwrap();
                }
            }));
            let result = backend.resolve_path(&p("dir/sub/up/new")).await;
            *lock_hook() = None;
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            if changes == 1 {
                let entry = result.unwrap();
                assert_eq!(
                    entry.ancestors,
                    [std::fs::metadata(root.join("dir")).unwrap().ino()]
                );
                assert_eq!(entry.canonical, Some(p("dir/new")));
            } else {
                assert!(matches!(result, Err(SmbError::PathNotFound)));
            }
        }
    }

    #[tokio::test]
    async fn resolution_preserves_each_hard_link_name() {
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("first"), b"x").unwrap();
        std::fs::hard_link(td.path().join("first"), td.path().join("second")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let first = backend.resolve_path(&p("first")).await.unwrap();
        let second = backend.resolve_path(&p("second")).await.unwrap();
        assert_ne!(first.entry_index, 0);
        assert_eq!(first.entry_index, second.entry_index);
        assert_eq!(first.canonical, None);
        assert_eq!(second.canonical, None);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn directory_and_symlink_aliases_resolve_to_the_stored_spelling() {
        let td = tempdir().unwrap();
        let root = td.path();
        std::fs::create_dir(root.join("caf\u{e9}")).unwrap();
        std::os::unix::fs::symlink("caf\u{e9}", root.join("li\u{e9}")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            let stored = entry.file_name().into_string().unwrap();
            let (composed, decomposed) = if entry.file_type().unwrap().is_symlink() {
                ("li\u{e9}", "lie\u{301}")
            } else {
                ("caf\u{e9}", "cafe\u{301}")
            };
            let alias = if stored == composed {
                decomposed
            } else {
                composed
            };
            let result = backend.resolve_path(&p(alias)).await.unwrap();
            assert_eq!(result.canonical, Some(p(&stored)));
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_nfd_nfc_lookup_and_alias_rename() {
        use std::fs;

        use crate::access_mask::{DELETE, FILE_READ_DATA};
        use crate::files::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};
        use crate::ntstatus::{STATUS_ACCESS_DENIED, STATUS_SUCCESS};
        use crate::tests::gated::{Gated, Op};
        use crate::tests::streams::{Client, Create, server_on};

        const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        const FILE_DIRECTORY_FILE: u32 = 0x1;
        const FILE_DELETE_ON_CLOSE: u32 = 0x1000;
        let td = tempdir().unwrap();
        let parent = "dire\u{301}";
        let nfd = "cafe\u{301}.txt";
        let stored = format!("{parent}\\{nfd}");
        let alias = "dir\u{e9}\\caf\u{e9}.txt";
        let dir = td.path().join(parent);
        let target = dir.join(nfd);
        fs::create_dir(&dir).unwrap();
        fs::write(&target, b"original").unwrap();
        fs::write(td.path().join("other.txt"), b"other").unwrap();

        let backend = Gated::new(LocalFsBackend::new(td.path()).unwrap());
        let rename = backend.arm(Op::Rename);
        let state = server_on(crate::Share::new("home", backend).public());
        let mut owner = Client::new(&state).await;
        let mut other = Client::new(&state).await;
        let held = owner
            .open(
                Create::new(alias)
                    .access(DELETE | FILE_READ_DATA, SHARE_ALL)
                    .options(FILE_DELETE_ON_CLOSE),
            )
            .await;
        let directory = Create::new(parent).options(FILE_DIRECTORY_FILE);
        for (from, to, replace) in [
            (Create::new("other.txt"), stored.as_str(), true),
            (directory, "moved", false),
        ] {
            let source = other.open(from.access(DELETE, SHARE_ALL)).await;
            let status = tokio::select! {
                _ = rename.reached() => panic!("rename to {to} reached the host with {alias} open"),
                status = other.rename(source, to, replace) => status,
            };
            assert_eq!(status, STATUS_ACCESS_DENIED, "{to}");
            other.close(source).await;
        }
        rename.release();
        assert_eq!(fs::read(&target).unwrap(), b"original");
        assert_eq!(fs::read(td.path().join("other.txt")).unwrap(), b"other");
        assert!(!td.path().join("moved").try_exists().unwrap());

        let file = other
            .open(Create::new(&stored).access(DELETE, SHARE_ALL))
            .await;
        assert_eq!(
            other.rename(file, "renamed.txt", false).await,
            STATUS_SUCCESS
        );
        other.close(file).await;
        let renamed = td.path().join("renamed.txt");
        assert!(!target.try_exists().unwrap());
        assert_eq!(fs::read(&renamed).unwrap(), b"original");
        owner.close(held).await;
        assert!(!renamed.try_exists().unwrap());

        let nfc = "caf\u{e9}";
        fs::write(dir.join(nfc), b"composed").unwrap();
        let stored = fs::read_dir(&dir).unwrap().next().unwrap().unwrap();
        let stored = stored.file_name().into_string().unwrap();
        fs::write(&target, b"decomposed").unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let (listing, _) = backend.open(&p(parent), opts_open_dir()).await.unwrap();
        for (pattern, expected) in [
            ("caf\u{e9}.txt", nfd),
            (nfd, nfd),
            ("caf?.txt", nfd),
            ("cafe\u{301}", stored.as_str()),
            (nfc, stored.as_str()),
        ] {
            let entries = listing.list_dir(Some(pattern)).await.unwrap();
            let names: Vec<_> = entries.iter().map(|e| e.info.name.as_str()).collect();
            assert_eq!(names, [expected], "{pattern:?}");
        }
        let two_chars = listing.list_dir(Some("caf??.txt")).await.unwrap();
        assert!(two_chars.is_empty());
        listing.close().await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_hard_link_survives_normalization_only_rename() {
        use std::fs;

        let td = tempdir().unwrap();
        let root = td.path();
        let nfd = "cafe\u{301}.txt";
        let nfc = "caf\u{e9}.txt";
        fs::write(root.join(nfd), b"original").unwrap();
        fs::hard_link(root.join(nfd), root.join("other.txt")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();

        backend.rename(&p(nfd), &p(nfc), true).await.unwrap();
        for name in [nfd, nfc, "other.txt"] {
            assert_eq!(fs::read(root.join(name)).unwrap(), b"original");
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_hard_link_delete_on_close_follows_rename_through_alias() {
        use std::fs;

        use crate::access_mask::{DELETE, FILE_READ_DATA};
        use crate::files::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};
        use crate::ntstatus::STATUS_SUCCESS;
        use crate::tests::streams::{Client, Create, server_on};

        const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        const FILE_DELETE_ON_CLOSE: u32 = 0x1000;
        let td = tempdir().unwrap();
        let root = td.path();
        let nfd = "cafe\u{301}.txt";
        let nfc = "caf\u{e9}.txt";
        fs::write(root.join(nfd), b"original").unwrap();
        fs::hard_link(root.join(nfd), root.join("other.txt")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        let state = server_on(crate::Share::new("home", backend).public());
        let mut owner = Client::new(&state).await;
        let mut other = Client::new(&state).await;
        let held = owner
            .open(
                Create::new(nfc)
                    .access(DELETE | FILE_READ_DATA, SHARE_ALL)
                    .options(FILE_DELETE_ON_CLOSE),
            )
            .await;
        let file = other.open(Create::new(nfd).access(DELETE, SHARE_ALL)).await;
        assert_eq!(other.rename(file, "moved.txt", false).await, STATUS_SUCCESS);
        other.close(file).await;
        let moved = root.join("moved.txt");
        assert!(!root.join(nfd).try_exists().unwrap());
        assert_eq!(fs::read(&moved).unwrap(), b"original");
        owner.close(held).await;
        assert!(!moved.try_exists().unwrap());
        assert_eq!(fs::read(root.join("other.txt")).unwrap(), b"original");
    }

    #[cfg(target_os = "macos")]
    mod macos_rename {
        use super::*;
        use crate::access_mask::{DELETE, FILE_READ_DATA};
        use crate::files::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};
        use crate::ntstatus::{STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS};
        use crate::tests::streams::{Client, Create, server_on};
        use std::fs;
        use std::process::Command;

        const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        const FILE_DELETE_ON_CLOSE: u32 = 0x1000;
        const FILE_CREATE: u32 = 2;
        const RING: &str = "xA\u{30a}";
        const COMPOSED: &str = "x\u{c5}";
        const ANGSTROM: &str = "x\u{212b}";
        const FIRST: &str = "x\u{2260}";
        const SECOND: &str = "x=\u{338}";

        struct Volume {
            _temp: tempfile::TempDir,
            root: PathBuf,
        }

        impl Volume {
            fn mount(format: &str) -> Self {
                let temp = tempdir().unwrap();
                let image = temp.path().join("test.dmg");
                let root = temp.path().join("volume");
                fs::create_dir(&root).unwrap();
                assert!(
                    Command::new("hdiutil")
                        .args(["create", "-quiet", "-size", "4m", "-fs", format])
                        .arg(&image)
                        .status()
                        .unwrap()
                        .success()
                );
                assert!(
                    Command::new("hdiutil")
                        .args(["attach", "-quiet", "-nobrowse", "-mountpoint"])
                        .arg(&root)
                        .arg(&image)
                        .status()
                        .unwrap()
                        .success()
                );
                Self { _temp: temp, root }
            }

            fn hard_links() -> Self {
                let volume = Self::mount("Case-sensitive HFS+");
                fs::write(volume.root.join(FIRST), b"original").unwrap();
                fs::hard_link(volume.root.join(FIRST), volume.root.join(SECOND)).unwrap();
                volume
            }

            fn angstrom_links() -> Self {
                let volume = Self::mount("HFS+");
                fs::write(volume.root.join(RING), b"original").unwrap();
                fs::hard_link(volume.root.join(RING), volume.root.join(ANGSTROM)).unwrap();
                volume
            }

            async fn client(&self) -> Client {
                let backend = LocalFsBackend::new(&self.root).unwrap();
                Client::new(&server_on(crate::Share::new("home", backend).public())).await
            }
        }

        impl Drop for Volume {
            fn drop(&mut self) {
                let detached = Command::new("hdiutil")
                    .args(["detach", "-quiet", "-force"])
                    .arg(&self.root)
                    .status()
                    .is_ok_and(|status| status.success());
                if !detached && !std::thread::panicking() {
                    panic!("failed to detach {}", self.root.display());
                }
            }
        }

        fn delete_on_close(name: &str) -> Create<'_> {
            Create::new(name)
                .access(DELETE | FILE_READ_DATA, SHARE_ALL)
                .options(FILE_DELETE_ON_CLOSE)
        }

        #[tokio::test]
        async fn rename_succeeds_when_the_destination_parent_moves_before_lookup() {
            use crate::tests::gated::{Gated, Op};

            let temp = tempdir().unwrap();
            let root = temp.path();
            fs::create_dir(root.join("dir")).unwrap();
            fs::write(root.join("old"), b"original").unwrap();
            let backend = Gated::new(LocalFsBackend::new(root).unwrap());
            let renamed = backend.arm_after(Op::Rename);
            let state = server_on(crate::Share::new("home", backend).public());
            let mut client = Client::new(&state).await;
            let held = client.open(delete_on_close("old")).await;
            let (status, ()) = tokio::join!(client.rename(held, "dir\\caf\u{e9}", false), async {
                renamed.reached().await;
                fs::rename(root.join("dir"), root.join("aside")).unwrap();
                renamed.release();
            });
            assert_eq!(status, STATUS_SUCCESS);
            fs::rename(root.join("aside"), root.join("dir")).unwrap();
            let dest = root.join("dir/caf\u{e9}");
            assert_eq!(fs::read(&dest).unwrap(), b"original");
            client.close(held).await;
            assert!(!dest.try_exists().unwrap());
        }

        #[tokio::test]
        async fn hfsx_delete_on_close_keeps_the_renamed_sibling() {
            let volume = Volume::hard_links();
            let mut client = volume.client().await;
            let held = client.open(delete_on_close(SECOND)).await;
            let file = client
                .open(Create::new(FIRST).access(DELETE, SHARE_ALL))
                .await;
            assert_eq!(client.rename(file, "moved", false).await, STATUS_SUCCESS);
            client.close(file).await;
            assert!(!volume.root.join(FIRST).try_exists().unwrap());
            assert_eq!(fs::read(volume.root.join(SECOND)).unwrap(), b"original");
            client.close(held).await;
            assert!(!volume.root.join(SECOND).try_exists().unwrap());
            assert_eq!(fs::read(volume.root.join("moved")).unwrap(), b"original");
        }

        #[tokio::test]
        async fn hfsx_replace_removes_only_the_source_link() {
            let volume = Volume::hard_links();
            let mut client = volume.client().await;
            let file = client
                .open(Create::new(FIRST).access(DELETE, SHARE_ALL))
                .await;
            assert_eq!(
                client.rename(file, SECOND, false).await,
                STATUS_OBJECT_NAME_COLLISION
            );
            assert!(volume.root.join(FIRST).try_exists().unwrap());
            assert_eq!(client.rename(file, SECOND, true).await, STATUS_SUCCESS);
            client.close(file).await;
            assert!(!volume.root.join(FIRST).try_exists().unwrap());
            assert_eq!(fs::read(volume.root.join(SECOND)).unwrap(), b"original");
        }

        #[tokio::test]
        async fn hfs_plus_alias_rename_keeps_independent_delete_dispositions() {
            let volume = Volume::angstrom_links();
            let mut client = volume.client().await;
            let file = client
                .open(Create::new(RING).access(DELETE, SHARE_ALL))
                .await;
            assert_eq!(client.rename(file, COMPOSED, true).await, STATUS_SUCCESS);
            client.close(file).await;
            for name in [RING, ANGSTROM] {
                assert_eq!(fs::read(volume.root.join(name)).unwrap(), b"original");
            }

            let backend = LocalFsBackend::new(&volume.root).unwrap();
            let resolved = backend.resolve_path(&p(COMPOSED)).await.unwrap();
            assert_eq!(resolved.canonical, Some(p(RING)));
            let alias = client.open(delete_on_close(COMPOSED)).await;
            let sibling = client.open(delete_on_close(ANGSTROM)).await;
            client.close(alias).await;
            assert!(!volume.root.join(RING).try_exists().unwrap());
            assert_eq!(fs::read(volume.root.join(ANGSTROM)).unwrap(), b"original");
            client.close(sibling).await;
            assert!(!volume.root.join(ANGSTROM).try_exists().unwrap());
        }

        #[tokio::test]
        async fn hfs_plus_replace_removes_only_the_source_link() {
            let volume = Volume::angstrom_links();
            let mut client = volume.client().await;
            let file = client
                .open(Create::new(RING).access(DELETE, SHARE_ALL))
                .await;
            assert_eq!(
                client.rename(file, ANGSTROM, false).await,
                STATUS_OBJECT_NAME_COLLISION
            );
            for name in [RING, ANGSTROM] {
                assert_eq!(fs::read(volume.root.join(name)).unwrap(), b"original");
            }
            assert_eq!(client.rename(file, ANGSTROM, true).await, STATUS_SUCCESS);
            client.close(file).await;
            assert!(!volume.root.join(RING).try_exists().unwrap());
            assert_eq!(fs::read(volume.root.join(ANGSTROM)).unwrap(), b"original");
        }

        #[tokio::test]
        async fn hfs_plus_delete_on_close_follows_a_case_change_and_second_rename() {
            let volume = Volume::mount("HFS+");
            fs::write(volume.root.join("old"), b"original").unwrap();
            let mut client = volume.client().await;
            let held = client.open(delete_on_close("old")).await;
            assert_eq!(client.rename(held, "OLD", false).await, STATUS_SUCCESS);
            let file = client
                .open(Create::new("OLD").access(DELETE, SHARE_ALL))
                .await;
            assert_eq!(client.rename(file, "moved", false).await, STATUS_SUCCESS);
            client.close(file).await;
            client.close(held).await;
            assert!(!volume.root.join("moved").try_exists().unwrap());
        }

        #[tokio::test]
        async fn hfs_plus_create_delete_on_close_follows_rename_by_stored_name() {
            let volume = Volume::mount("HFS+");
            let mut client = volume.client().await;
            let creator = client
                .open(delete_on_close("caf\u{e9}").disposition(FILE_CREATE))
                .await;
            let file = client
                .open(Create::new("cafe\u{301}").access(DELETE, SHARE_ALL))
                .await;
            assert_eq!(client.rename(file, "moved", false).await, STATUS_SUCCESS);
            client.close(file).await;
            let moved = volume.root.join("moved");
            assert!(moved.try_exists().unwrap());
            client.close(creator).await;
            assert!(!moved.try_exists().unwrap());
        }

        #[tokio::test]
        async fn hfs_plus_delete_on_close_follows_the_stored_name() {
            let volume = Volume::mount("HFS+");
            fs::write(volume.root.join("old"), b"original").unwrap();
            fs::hard_link(volume.root.join("old"), volume.root.join("sibling")).unwrap();
            let mut client = volume.client().await;
            let held = client.open(delete_on_close("old")).await;
            assert_eq!(
                client.rename(held, "caf\u{e9}", false).await,
                STATUS_SUCCESS
            );
            let stored = "cafe\u{301}";
            assert!(
                fs::read_dir(&volume.root)
                    .unwrap()
                    .any(|entry| entry.unwrap().file_name() == stored)
            );
            let file = client
                .open(Create::new(stored).access(DELETE, SHARE_ALL))
                .await;
            assert_eq!(client.rename(file, "moved", false).await, STATUS_SUCCESS);
            client.close(file).await;
            assert_eq!(fs::read(volume.root.join("moved")).unwrap(), b"original");
            client.close(held).await;
            assert!(!volume.root.join("moved").try_exists().unwrap());
            assert_eq!(fs::read(volume.root.join("sibling")).unwrap(), b"original");
        }
    }

    #[tokio::test]
    async fn ancestor_indexes_match_the_directories_opened_along_the_resolved_path() {
        let td = tempdir().unwrap();
        let root = td.path();
        std::fs::create_dir_all(root.join("dir/sub")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        let mut ids = Vec::new();
        for dir in ["dir", "dir/sub"] {
            let (handle, _) = backend.open(&p(dir), opts_open_dir()).await.unwrap();
            ids.push(handle.stat().await.unwrap().file_index);
            handle.close().await.unwrap();
        }
        for name in ["", "dir"] {
            assert!(
                backend
                    .resolve_path(&p(name))
                    .await
                    .unwrap()
                    .ancestors
                    .is_empty()
            );
        }
        assert_eq!(
            backend
                .resolve_path(&p("dir/sub/new"))
                .await
                .unwrap()
                .ancestors,
            ids
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            std::fs::create_dir(root.join("via")).unwrap();
            symlink("../dir/sub", root.join("via/link")).unwrap();
            symlink("via/link", root.join("alias")).unwrap();
            assert_eq!(
                backend
                    .resolve_path(&p("alias/new"))
                    .await
                    .unwrap()
                    .ancestors,
                ids
            );
            symlink("..", root.join("outside")).unwrap();
            assert!(backend.resolve_path(&p("outside/new")).await.is_err());
        }
    }

    #[tokio::test]
    async fn directory_file_index_is_the_same_for_every_open_and_listing() {
        let td = tempdir().unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();

        let root = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;
        let listed = root.list_dir(None).await.unwrap();
        let first = backend.open(&p("d"), opts_open_dir()).await.unwrap().0;
        let second = backend.open(&p("d"), opts_open_dir()).await.unwrap().0;
        let id = first.stat().await.unwrap().file_index;
        assert_ne!(id, 0);
        assert_eq!(second.stat().await.unwrap().file_index, id);
        let entry = listed.iter().find(|e| e.info.name == "d").unwrap();
        assert_eq!(entry.info.file_index, id);
    }

    #[test]
    fn file_index_keeps_root_device_inodes_and_separates_other_devices() {
        let root = Some(0x803);
        assert_eq!(file_index(root, Some((0x803, 42))), 42);
        assert_eq!(file_index(None, Some((0x803, 42))), 42);
        assert_eq!(file_index(root, None), 0);
        assert_ne!(
            file_index(root, Some((0x803, 1))),
            file_index(root, Some((0x2b, 1)))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_index_is_the_inode_on_the_root_device() {
        use std::os::unix::fs::MetadataExt as _;

        let td = tempdir().unwrap();
        std::fs::write(td.path().join("f.txt"), b"x").unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let h = backend.open(&p("f.txt"), opts_open_ro()).await.unwrap().0;
        let ino = std::fs::metadata(td.path().join("f.txt")).unwrap().ino();
        assert_eq!(h.stat().await.unwrap().file_index, ino);
    }

    #[tokio::test]
    async fn stat_and_listings_report_the_host_mode() {
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("f.txt"), b"x").unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |name: &str, mode| {
                let perms = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(td.path().join(name), perms).unwrap();
            };
            mode("f.txt", 0o751);
            mode("d", 0o710);
        }
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let root = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;
        let listed = root.list_dir(None).await.unwrap();
        let listed_mode = |name: &str| {
            listed
                .iter()
                .find(|e| e.info.name == name)
                .expect(name)
                .info
                .unix_mode
        };
        let h = backend.open(&p("f.txt"), opts_open_ro()).await.unwrap().0;
        let stat = h.stat().await.unwrap().unix_mode;
        let (file, dir) = if cfg!(unix) {
            (Some(0o100_751), Some(0o040_710))
        } else {
            (None, None)
        };
        assert_eq!(stat, file);
        assert_eq!(listed_mode("f.txt"), file);
        assert_eq!(listed_mode("d"), dir);
    }

    /// Needs mounts below `/` whose roots share an inode number, as procfs,
    /// sysfs and tmpfs roots do on Linux.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn file_index_differs_across_mounts_with_equal_inodes() {
        use std::os::unix::fs::MetadataExt as _;

        let mounts: Vec<_> = ["proc", "sys", "dev", "tmp"]
            .into_iter()
            .filter_map(|name| {
                let md = std::fs::metadata(Path::new("/").join(name)).ok()?;
                Some((name, md.dev(), md.ino()))
            })
            .collect();
        let pair = mounts.iter().enumerate().find_map(|(i, a)| {
            mounts[i + 1..]
                .iter()
                .find(|b| a.1 != b.1 && a.2 == b.2)
                .map(|b| (a.0, b.0))
        });
        let Some((a, b)) = pair else {
            eprintln!("no two mounts below / share an inode number; skipping");
            return;
        };
        let backend = LocalFsBackend::new("/").unwrap();
        let root = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;
        let listed = root.list_dir(None).await.unwrap();
        let mut ids = Vec::new();
        for name in [a, b] {
            let h = backend.open(&p(name), opts_open_dir()).await.unwrap().0;
            let id = h.stat().await.unwrap().file_index;
            let entry = listed.iter().find(|e| e.info.name == name).unwrap();
            assert_eq!(entry.info.file_index, id, "{name}");
            ids.push(id);
        }
        assert_ne!(ids[0], ids[1], "{a} and {b}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unlink_open_preserves_a_replacement_after_lookup() {
        use std::fs;
        use std::os::windows::fs::symlink_file;

        let mut failures = Vec::new();
        for trash in [false, true] {
            for kind in ["file", "directory", "symlink"] {
                let td = tempdir().unwrap();
                let root = td.path();
                fs::write(root.join("target"), b"data").unwrap();
                for name in ["entry", "replacement"] {
                    let path = root.join(name);
                    match kind {
                        "symlink" => symlink_file("target", path).unwrap(),
                        "directory" => fs::create_dir(path).unwrap(),
                        _ => fs::write(path, name).unwrap(),
                    }
                }
                let backend = LocalFsBackend::new(root).unwrap();
                let backend = if trash {
                    backend.without_posix_delete()
                } else {
                    backend
                };
                let path = p("entry");
                let original = backend.resolve_path(&path).await.unwrap();
                let replacement = backend.resolve_path(&p("replacement")).await.unwrap();
                assert_ne!(original.entry_index, replacement.entry_index);
                let dir = root.to_owned();
                let backend = backend.after_locate(move || {
                    fs::rename(dir.join("entry"), dir.join("saved")).unwrap();
                    fs::rename(dir.join("replacement"), dir.join("entry")).unwrap();
                });
                let result = backend
                    .unlink_open_entry(&path, original.entry_index, original.is_symlink)
                    .await;
                let found = backend.resolve_path(&path).await.unwrap().entry_index;
                if !matches!(result, Err(SmbError::NotFound)) || found != replacement.entry_index {
                    failures.push((trash, kind, result, found));
                }
                assert_eq!(fs::read(root.join("target")).unwrap(), b"data");
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[tokio::test]
    async fn unlink_open_removes_symlink() {
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as symlink;

        let td = tempdir().unwrap();
        let root = td.path();
        let link = root.join("sub/up");
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("t"), b"data").unwrap();
        std::fs::write(root.join("other"), b"other").unwrap();
        let up = Path::new("..").join("t");
        let other = Path::new("..").join("other");
        symlink(&up, &link).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        let path = p("sub\\up");
        let (handle, _) = backend.open(&path, opts_open_ro()).await.unwrap();
        let target_info = handle.stat().await.unwrap();
        let target = backend.resolve_path(&p("t")).await.unwrap();
        assert_eq!(target_info.file_index, target.entry_index);

        backend
            .unlink_open(&path, target_info.file_index)
            .await
            .unwrap();
        assert!(!link.is_symlink());
        assert_eq!(std::fs::read(root.join("t")).unwrap(), b"data");

        symlink(&up, &link).unwrap();
        let original = backend.resolve_path(&path).await.unwrap();
        symlink(&other, root.join("replacement")).unwrap();
        std::fs::rename(root.join("replacement"), &link).unwrap();
        for index in [target_info.file_index, original.entry_index] {
            assert!(matches!(
                backend.unlink_open(&path, index).await,
                Err(SmbError::NotFound)
            ));
            assert_eq!(std::fs::read_link(&link).unwrap(), other);
        }
        assert_eq!(std::fs::read(&link).unwrap(), b"other");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unlink_open_requires_the_entry_index_for_unreachable_targets() {
        use std::os::unix::fs::symlink;

        let td = tempdir().unwrap();
        let root = td.path().join("share");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("t"), b"data").unwrap();
        std::fs::hard_link(root.join("t"), td.path().join("outside")).unwrap();
        let backend = LocalFsBackend::new(&root).unwrap();
        let index = backend.resolve_path(&p("t")).await.unwrap().entry_index;
        let path = p("link");
        for target in ["missing", "../outside"] {
            symlink(target, root.join("link")).unwrap();
            let entry = backend.resolve_path(&path).await.unwrap();
            assert!(matches!(
                backend.unlink_open(&path, index).await,
                Err(SmbError::NotFound)
            ));
            assert!(root.join("link").is_symlink());
            backend.unlink_open(&path, entry.entry_index).await.unwrap();
            assert!(!root.join("link").is_symlink());
        }
        assert_eq!(std::fs::read(td.path().join("outside")).unwrap(), b"data");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unlink_removes_empty_dirs_and_symlinks_as_links() {
        use std::os::unix::fs::symlink;

        let td = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::fs::write(outside.path().join("keep.txt"), b"x").unwrap();
        let root = td.path();
        std::fs::create_dir(root.join("empty")).unwrap();
        std::fs::create_dir(root.join("target")).unwrap();
        std::fs::write(root.join("target").join("inside.txt"), b"x").unwrap();
        symlink(root.join("target"), root.join("link_in")).unwrap();
        symlink(outside.path(), root.join("link_out")).unwrap();
        symlink(root.join("missing"), root.join("dangling")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();

        backend.unlink(&p("empty")).await.unwrap();
        assert!(!root.join("empty").exists());

        for link in ["link_in", "link_out", "dangling"] {
            backend.unlink(&p(link)).await.unwrap();
            assert!(root.join(link).symlink_metadata().is_err(), "{link}");
        }
        assert!(root.join("target").join("inside.txt").exists());
        assert!(outside.path().join("keep.txt").exists());
    }

    #[test]
    fn cross_device_error_maps_to_not_same_device() {
        assert!(matches!(
            io_to_smb(io::ErrorKind::CrossesDevices.into()),
            SmbError::NotSameDevice
        ));
    }

    #[cfg(unix)]
    pub(super) type StatHook = Arc<dyn Fn(&str) -> io::Result<()> + Send + Sync>;

    #[cfg(unix)]
    tokio::task_local! {
        pub(super) static BEFORE_STAT: StatHook;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn symlink_over_its_target_preserves_the_destination() {
        use std::fs;
        use std::os::windows::fs::symlink_file;

        let td = tempdir().unwrap();
        let root = td.path();
        fs::write(root.join("file"), b"data").unwrap();
        symlink_file("file", root.join("alias")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        for to in ["alias", "file"] {
            symlink_file("file", root.join("src")).unwrap();
            let before = backend.resolve_path(&p(to)).await.unwrap();
            backend.rename(&p("src"), &p(to), true).await.unwrap();
            let after = backend.resolve_path(&p(to)).await.unwrap();
            assert_eq!(before.entry_index, after.entry_index);
            assert!(!root.join("src").is_symlink());
            assert!(root.join("alias").is_symlink());
            assert!(!root.join("file").is_symlink());
            assert_eq!(fs::read(root.join("alias")).unwrap(), b"data");
        }
    }

    #[tokio::test]
    async fn dependent_link_move_resolves_the_destination_parent_before_dot_dot() {
        use std::fs;
        #[cfg(unix)]
        use std::os::unix::fs::{symlink, symlink as symlink_dir};
        #[cfg(windows)]
        use std::os::windows::fs::{symlink_dir, symlink_file as symlink};

        let td = tempdir().unwrap();
        let root = td.path();
        let parent = Path::new("dir").join("sub");
        fs::create_dir_all(root.join(&parent)).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("file"), b"real").unwrap();
        fs::write(root.join("dir/file"), b"other").unwrap();
        symlink_dir(&parent, root.join("alias")).unwrap();
        symlink(Path::new("..").join("file"), root.join("sub/src")).unwrap();
        let via = Path::new("..").join("..").join("sub").join("src");
        symlink(&via, root.join("dir/sub/dst")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        assert!(matches!(
            backend.rename(&p(r"sub\src"), &p(r"alias\dst"), true).await,
            Err(SmbError::AccessDenied)
        ));
        assert_eq!(fs::read_link(root.join("dir/sub/dst")).unwrap(), via);
        assert_eq!(fs::read(root.join("dir/sub/dst")).unwrap(), b"real");

        fs::remove_file(root.join("dir/file")).unwrap();
        fs::hard_link(root.join("file"), root.join("dir/file")).unwrap();
        backend
            .rename(&p(r"sub\src"), &p(r"alias\dst"), true)
            .await
            .unwrap();
        assert!(!root.join("sub/src").is_symlink());
        assert_eq!(fs::read(root.join("dir/sub/dst")).unwrap(), b"real");
    }

    async fn check_dependent_link_move(other: bool) {
        use std::fs;
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as symlink;

        let td = tempdir().unwrap();
        let root = td.path();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/file"), b"real").unwrap();
        if other {
            fs::write(root.join("file"), b"other").unwrap();
        }
        let src = Path::new("sub").join("src");
        symlink("file", root.join(&src)).unwrap();
        symlink(&src, root.join("dst")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        assert!(matches!(
            backend.rename(&p(r"sub\src"), &p("dst"), true).await,
            Err(SmbError::AccessDenied)
        ));
        assert_eq!(fs::read_link(root.join(&src)).unwrap(), Path::new("file"));
        assert_eq!(fs::read_link(root.join("dst")).unwrap(), src);
        assert_eq!(fs::read(root.join("dst")).unwrap(), b"real");
        if other {
            assert_eq!(fs::read(root.join("file")).unwrap(), b"other");
        } else {
            assert!(!root.join("file").exists());
        }
    }

    #[tokio::test]
    async fn dependent_link_move_cannot_dangle() {
        check_dependent_link_move(false).await;
    }

    #[tokio::test]
    async fn dependent_link_move_cannot_switch_files() {
        check_dependent_link_move(true).await;
    }

    async fn rename_over_dependent_link(target: &str) {
        use std::fs;
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        #[cfg(windows)]
        use std::os::windows::fs::symlink_file as symlink;

        let td = tempdir().unwrap();
        let root = td.path();
        fs::write(root.join("file"), b"data").unwrap();
        symlink("file", root.join("src")).unwrap();
        symlink("src", root.join("mid")).unwrap();
        symlink(target, root.join("dst")).unwrap();
        let backend = LocalFsBackend::new(root).unwrap();
        backend.rename(&p("src"), &p("dst"), true).await.unwrap();
        assert!(!root.join("src").is_symlink());
        assert_eq!(fs::read(root.join("dst")).unwrap(), b"data");
        assert_eq!(fs::read_link(root.join("dst")).unwrap(), Path::new("file"));
    }

    #[tokio::test]
    async fn rename_over_directly_dependent_link() {
        rename_over_dependent_link("src").await;
    }

    #[tokio::test]
    async fn rename_over_indirectly_dependent_link() {
        rename_over_dependent_link("mid").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn read_only_listing_hides_stream_store_without_cached_identity() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap().read_only();
        if !backend.capabilities().named_streams {
            return;
        }
        use std::os::unix::fs::{PermissionsExt, symlink};
        let store = td.path().join(".smb-streams");
        std::fs::create_dir(&store).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(td.path().join("visible"), b"data").unwrap();
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        assert!(backend.store.as_ref().unwrap().key().unwrap().is_none());
        for errno in [libc::EACCES, libc::EIO] {
            let hook: StatHook = Arc::new(move |_| Err(io::Error::from_raw_os_error(errno)));
            let entries = BEFORE_STAT.scope(hook, dir.list_dir(None)).await.unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].info.name, "visible");
            assert_eq!(entries[0].info.file_index, 0);
        }
        rustix::fs::setxattr(
            &store,
            "user.DosStream.label:$DATA",
            b"secret\0",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        std::fs::create_dir(td.path().join("sub")).unwrap();
        symlink(".smb-streams", td.path().join("alias")).unwrap();
        symlink("../.smb-streams", td.path().join("sub/alias")).unwrap();
        let (sub, _) = backend.open(&p("sub"), opts_open_dir()).await.unwrap();
        let streams = [("label".parse().unwrap(), 16)];
        for mode in [0o755, 0o011, 0o755] {
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(mode)).unwrap();
            for handle in [&dir, &sub] {
                let entries = handle.list_dir(Some("alias")).await.unwrap();
                let peek = handle.peek_streams(&[("alias", &streams)]).await.unwrap();
                assert!(entries.is_empty());
                assert_eq!(peek, vec![vec![None]]);
            }
            assert!(backend.store.as_ref().unwrap().key().unwrap().is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn permission_loss_hides_stream_store_aliases_until_lookup_recovers() {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt, symlink};

        if rustix::process::geteuid().is_root() {
            return;
        }
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        if !backend.capabilities().named_streams {
            return;
        }
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        fs::write(td.path().join("visible"), b"data").unwrap();
        symlink(".smb-streams", td.path().join("private")).unwrap();
        symlink("visible", td.path().join("alias")).unwrap();
        let root = td.path().to_owned();
        let hook: StatHook =
            Arc::new(move |_| fs::set_permissions(&root, fs::Permissions::from_mode(0o400)));
        let result = BEFORE_STAT.scope(hook, dir.list_dir(None)).await;
        fs::set_permissions(td.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let entries = result.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].info.name, "visible");
        let entries = dir.list_dir(None).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .any(|e| e.info.name == "alias" && e.info.end_of_file == 4)
        );
        assert!(entries.iter().any(|e| e.info.name == "visible"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peek_streams_rejects_the_store_itself() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        if !backend.capabilities().named_streams {
            return;
        }
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        rustix::fs::setxattr(
            td.path().join(".smb-streams"),
            "user.DosStream.label:$DATA",
            b"secret\0",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        let streams = [("label".parse().unwrap(), 16)];
        let peek = dir
            .peek_streams(&[(".smb-streams", &streams)])
            .await
            .unwrap();
        assert_eq!(peek, vec![vec![None]]);
    }

    #[cfg(unix)]
    fn assert_same_listing(a: &FileInfo, b: &FileInfo) {
        let fields = |info: &FileInfo| {
            (
                info.name.clone(),
                (info.end_of_file, info.allocation_size),
                (info.file_attributes, info.read_only, info.is_directory),
                info.creation_time,
                info.last_access_time,
                info.last_write_time,
                info.change_time,
                info.file_index,
                info.ea_size,
                info.unix_mode,
            )
        };
        assert_eq!(fields(a), fields(b));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unreadable_entry_stat_does_not_fail_listing() {
        use crate::backend::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let td = tempdir().unwrap();
        for (name, data) in [("a.txt", "one"), ("bad.txt", "two"), ("z.txt", "three")] {
            fs::write(td.path().join(name), data).unwrap();
        }
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        let list = async |hook: StatHook| {
            let mut entries = BEFORE_STAT.scope(hook, dir.list_dir(Some("*"))).await?;
            entries.sort_by(|a, b| a.info.name.cmp(&b.info.name));
            Ok::<_, SmbError>(entries)
        };
        let baseline = list(Arc::new(|_| Ok(()))).await.unwrap();
        let check_neighbors = |a: &FileInfo, z: &FileInfo| {
            assert_eq!((a.name.as_str(), a.end_of_file), ("a.txt", 3));
            assert_eq!((z.name.as_str(), z.end_of_file), ("z.txt", 5));
            assert_same_listing(a, &baseline[0].info);
            assert_same_listing(z, &baseline[2].info);
        };
        let fail = |errno| -> StatHook {
            Arc::new(move |name| {
                if name == "bad.txt" {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                Ok(())
            })
        };
        for errno in [libc::ENOTCONN, libc::EACCES, libc::ESTALE, libc::EIO] {
            let entries = list(fail(errno)).await.unwrap();
            assert_eq!(entries.len(), 3);
            check_neighbors(&entries[0].info, &entries[2].info);
            let bad = &entries[1].info;
            assert_eq!(bad.attributes(), FILE_ATTRIBUTE_NORMAL);
            assert_same_listing(bad, &FileInfo::new("bad.txt"));
            let exact = BEFORE_STAT
                .scope(fail(errno), dir.list_dir(Some("bad.txt")))
                .await
                .unwrap();
            assert_eq!(exact.len(), 1);
            assert_same_listing(&exact[0].info, bad);
        }
        assert!(matches!(
            list(fail(libc::EINVAL)).await,
            Err(SmbError::NameInvalid)
        ));

        let bad = td.path().join("bad.txt");
        let removed = bad.clone();
        let entries = list(Arc::new(move |name| {
            if name == "bad.txt" {
                fs::remove_file(&removed)?;
            }
            Ok(())
        }))
        .await
        .unwrap();
        assert_eq!(entries.len(), 2);
        check_neighbors(&entries[0].info, &entries[1].info);

        fs::create_dir(&bad).unwrap();
        let entries = list(fail(libc::EIO)).await.unwrap();
        let mut expected = FileInfo::new("bad.txt");
        expected.is_directory = true;
        assert_eq!(entries[1].info.attributes(), FILE_ATTRIBUTE_DIRECTORY);
        assert_same_listing(&entries[1].info, &expected);
        let exact = BEFORE_STAT
            .scope(fail(libc::EIO), dir.list_dir(Some("bad.txt")))
            .await
            .unwrap();
        assert_same_listing(&exact[0].info, &expected);

        // Drop search permission after the directory iterator has opened.
        let root = td.path().to_owned();
        let result = list(Arc::new(move |_| {
            fs::set_permissions(&root, fs::Permissions::from_mode(0o400))
        }))
        .await;
        let stat = fs::metadata(&bad);
        fs::set_permissions(td.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let entries = result.unwrap();
        if let Err(e) = stat {
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[1].info.attributes(), FILE_ATTRIBUTE_DIRECTORY);
            assert!(entries.iter().all(|e| e.info.file_index == 0));
        }
        if !rustix::process::geteuid().is_root() {
            fs::set_permissions(td.path(), fs::Permissions::from_mode(0o100)).unwrap();
            let denied = dir.list_dir(Some("bad.txt")).await;
            fs::set_permissions(td.path(), fs::Permissions::from_mode(0o700)).unwrap();
            assert!(matches!(denied, Err(SmbError::AccessDenied)));
        }
        let recovered = dir.list_dir(Some("bad.txt")).await.unwrap();
        assert_ne!(recovered[0].info.file_index, 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exact_name_dangling_link_reports_current_metadata() {
        use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, utimensat};
        use std::os::unix::fs::symlink;

        let td = tempdir().unwrap();
        let link = td.path().join("link");
        symlink("missing", &link).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        let old = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        utimensat(
            CWD,
            &link,
            &Timestamps {
                last_access: old,
                last_modification: old,
            },
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .unwrap();
        // Each readlink can advance the timestamp again on a strictatime mount.
        for pattern in [Some("link"), None] {
            let entries = dir.list_dir(pattern).await.unwrap();
            let accessed = link.symlink_metadata().unwrap().accessed().unwrap();
            assert_eq!(
                entries[0].info.last_access_time,
                system_time_to_filetime(accessed)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exact_name_omits_link_removed_during_resolution() {
        if !crate::tests::util::alone_in_child(
            module_path!(),
            "exact_name_omits_link_removed_during_resolution",
        ) {
            return;
        }
        let td = tempdir().unwrap();
        let sub = td.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let link = sub.join("link");
        std::os::unix::fs::symlink("../missing", &link).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let (dir, _) = backend.open(&p("sub"), opts_open_dir()).await.unwrap();
        *lock_hook() = Some(Box::new(move || std::fs::remove_file(&link).unwrap()));
        let exact = dir.list_dir(Some("link")).await.unwrap();
        *lock_hook() = None;
        assert!(!sub.join("link").is_symlink());
        assert!(exact.is_empty());
    }

    #[cfg(target_os = "linux")]
    async fn trace_exact_queries() {
        use std::os::unix::fs::PermissionsExt;

        for (mode, label) in [(0o700, "cached"), (0o755, "read-only")] {
            let td = tempdir().unwrap();
            let store = td.path().join(".smb-streams");
            std::fs::create_dir(&store).unwrap();
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(mode)).unwrap();
            std::fs::write(td.path().join("hit"), b"data").unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let backend = if mode == 0o755 {
                backend.read_only()
            } else {
                backend
            };
            let (dir, _) = backend
                .open(&SmbPath::root(), opts_open_dir())
                .await
                .unwrap();
            let streams = backend.store.as_ref().unwrap();
            assert_eq!(streams.key().unwrap().is_some(), mode == 0o700);
            let long = "\u{e9}".repeat(128);
            for (case, name) in [("hit", "hit"), ("miss", "miss"), ("long", long.as_str())] {
                eprintln!("BEGIN {label} {case}");
                let result = dir.list_dir(Some(name)).await.unwrap();
                eprintln!("END");
                assert_eq!(result.len(), usize::from(name == "hit"));
            }
            if mode == 0o755 {
                std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
                eprintln!("BEGIN recovered hit");
                let result = dir.list_dir(Some("hit")).await.unwrap();
                eprintln!("END");
                assert_eq!(result.len(), 1);
                assert!(streams.key().unwrap().is_some());
            }
            assert!(dir.list_dir(Some(".smb-streams")).await.unwrap().is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    fn trace_queries(test: &str, inject: bool) -> Option<String> {
        let module = module_path!().split_once("::").unwrap().1;
        let mut cmd = std::process::Command::new("strace");
        cmd.args([
            "-f",
            "-qq",
            "-e",
            "signal=none",
            "-e",
            "trace=%%stat,%%statfs,?open,openat,openat2,getdents64",
        ]);
        if inject {
            cmd.args(["-e", "inject=fstatfs:error=EIO"]);
        }
        let out = cmd
            .arg(std::env::current_exe().unwrap())
            .args([&format!("{module}::{test}"), "--exact", "--nocapture"])
            .env("SMB_TRACE_QUERIES", "1")
            .output();
        let out = match out {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            result => result.unwrap(),
        };
        let trace = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "{trace}");
        Some(trace)
    }

    #[cfg(target_os = "linux")]
    fn query_trace<'a>(trace: &'a str, label: &str) -> &'a str {
        trace
            .split_once(&format!("BEGIN {label}\n"))
            .unwrap()
            .1
            .split_once("END\n")
            .unwrap()
            .0
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exact_name_enumerates_when_filesystem_probe_fails() {
        if std::env::var_os("SMB_TRACE_QUERIES").is_none()
            && let Some(trace) =
                trace_queries("exact_name_enumerates_when_filesystem_probe_fails", true)
        {
            let queries = query_trace(&trace, "unicode");
            assert!(queries.contains("INJECTED"), "{queries}");
            assert!(queries.contains("getdents64("), "{queries}");
            return;
        }
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("caf\u{e9}"), b"data").unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        eprintln!("BEGIN unicode");
        let result = dir.list_dir(Some("cafe\u{301}")).await.unwrap();
        eprintln!("END");
        assert!(result.is_empty());
        assert_eq!(dir.list_dir(Some("caf\u{e9}")).await.unwrap().len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exact_name_query_is_constant_time() {
        use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
        use std::fs;
        use std::os::unix::fs::{DirBuilderExt, symlink};

        if std::env::var_os("SMB_TRACE_QUERIES").is_some() {
            return trace_exact_queries().await;
        }
        let td = tempdir().unwrap();
        let root = td.path().join("share");
        fs::create_dir(&root).unwrap();
        for i in 0..10_000 {
            fs::File::create(root.join(format!("f{i:04}"))).unwrap();
        }
        fs::write(root.join("f5000"), b"target").unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join(".smb-streams"))
            .unwrap();
        let backend = LocalFsBackend::new(&root).unwrap();
        let caps = backend.capabilities();
        if !caps.case_sensitive {
            return;
        }
        let direct = volume::name_lookup(&backend.root) == volume::NameLookup::Exact;
        if let Ok(st) = rustix::fs::fstatfs(&*backend.root)
            && st.f_type as u32 == libc::TMPFS_MAGIC as u32
            && let Ok(file) = backend.root.open(".")
            && rustix::fs::ioctl_getflags(file).is_ok()
        {
            assert!(direct);
        }
        if direct
            && caps.named_streams
            && let Some(trace) = trace_queries("exact_name_query_is_constant_time", false)
        {
            for label in [
                "cached hit",
                "cached miss",
                "read-only hit",
                "read-only miss",
                "recovered hit",
                "cached long",
                "read-only long",
            ] {
                let section = query_trace(&trace, label);
                let calls = section.lines().count();
                let scans = section.matches("getdents64(").count();
                eprintln!("{label}: {calls} calls, {scans} getdents64");
                if label == "recovered hit" {
                    assert!(section.contains(".smb-streams"), "{section}");
                }
                assert_eq!(scans, 0, "{section}");
                assert!((1..=5).contains(&calls), "{section}");
            }
        }
        if caps.extended_attributes {
            open(&backend, "f5000")
                .await
                .set_eas(&[crate::Ea::new("tag", "value")])
                .await
                .unwrap();
        }
        let (dir, _) = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap();
        let all = dir.list_dir(None).await.unwrap();
        let expected = &all.iter().find(|e| e.info.name == "f5000").unwrap().info;
        assert_eq!(expected.ea_size > 0, caps.extended_attributes);

        // Reading directory entries raises IN_ACCESS even when no names match.
        let watch = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
        inotify::add_watch(&watch, &root, WatchFlags::ACCESS).unwrap();
        let scanned = || match rustix::io::read(&watch, &mut [0u8; 4096][..]) {
            Ok(_) => true,
            Err(rustix::io::Errno::AGAIN) => false,
            Err(e) => panic!("inotify read: {e}"),
        };
        let hit = dir.list_dir(Some("f5000")).await.unwrap();
        let hit_scanned = scanned();
        let miss = dir.list_dir(Some("missing")).await.unwrap();
        let miss_scanned = scanned();
        let long = dir.list_dir(Some(&"\u{e9}".repeat(128))).await.unwrap();
        assert!(long.is_empty());
        assert_eq!(scanned(), !direct);
        assert_eq!(hit.len(), 1);
        assert_same_listing(&hit[0].info, expected);
        assert!(miss.is_empty());
        assert_eq!((hit_scanned, miss_scanned), (!direct, !direct));
        let unsized_hit = dir.list_dir_sized(Some("f5000"), false).await.unwrap();
        assert_eq!(unsized_hit[0].info.ea_size, 0);
        assert_eq!(scanned(), !direct);

        let mut listed =
            ListedDir::new(&backend.root, &backend.root, backend.store.as_deref(), None).unwrap();
        listed.lookup = volume::NameLookup::encrypted_ext4();
        let encrypted =
            list_entries(&listed, Some("f5000"), backend.root_dev, backend.eas, None).unwrap();
        assert!(scanned());
        assert_eq!(encrypted.len(), 1);
        assert_same_listing(&encrypted[0].info, expected);

        let wanted: Vec<_> = (5000..5010).map(|i| format!("f{i}")).collect();
        for pattern in ["f500*", "f500?", "f500<", "f500>"] {
            let entries = dir.list_dir(Some(pattern)).await.unwrap();
            assert!(scanned(), "{pattern}");
            let mut names: Vec<_> = entries.into_iter().map(|e| e.info.name).collect();
            names.sort();
            assert_eq!(names, wanted, "{pattern}");
        }
        assert_eq!(dir.list_dir(Some("f5000\"")).await.unwrap().len(), 1);
        assert!(scanned());

        fs::create_dir(root.join("a")).unwrap();
        fs::write(root.join("a/b"), b"nested").unwrap();
        fs::write(td.path().join("outside"), b"private").unwrap();
        symlink("../f5000", root.join("a/link")).unwrap();
        symlink("../../outside", root.join("a/escape")).unwrap();
        for name in [".", "..", "a/b", r"a\b", "f5000\0", "F5000"] {
            assert!(
                dir.list_dir(Some(name)).await.unwrap().is_empty(),
                "{name:?}"
            );
        }
        if caps.named_streams {
            symlink(".smb-streams", root.join("alias")).unwrap();
            for name in [".smb-streams", "alias"] {
                assert!(dir.list_dir(Some(name)).await.unwrap().is_empty(), "{name}");
            }
        }
        let (sub, _) = backend.open(&p("a"), opts_open_dir()).await.unwrap();
        let link = sub.list_dir(Some("link")).await.unwrap();
        assert_eq!(link[0].info.file_index, expected.file_index);
        assert_eq!(link[0].info.end_of_file, expected.end_of_file);
        assert_eq!(link[0].info.ea_size, expected.ea_size);
        let escape = sub.list_dir(Some("escape")).await.unwrap();
        assert_eq!(escape[0].info.unix_mode.unwrap() & 0o170_000, 0o120_000);
    }

    #[tokio::test]
    async fn list_dir_pattern_matching() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();

        for name in ["a.txt", "b.txt", "c.log", "README"] {
            let h = backend.open(&p(name), opts_create()).await.unwrap().0;
            h.close().await.unwrap();
        }

        let dir_h = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;

        let txts = dir_h.list_dir(Some("*.txt")).await.unwrap();
        let names: Vec<_> = txts.iter().map(|e| e.info.name.as_str()).collect();
        assert_eq!(names.len(), 2, "expected 2 .txt files, got {names:?}");
        assert!(names.contains(&"a.txt"));
        assert!(names.contains(&"b.txt"));

        // Single-char wildcard.
        let one = dir_h.list_dir(Some("?.log")).await.unwrap();
        let names: Vec<_> = one.iter().map(|e| e.info.name.as_str()).collect();
        assert_eq!(names, vec!["c.log"]);

        // Case follows the host's lookup rule.
        let any_txt = dir_h.list_dir(Some("*.TXT")).await.unwrap();
        let expected = if backend.capabilities().case_sensitive {
            0
        } else {
            2
        };
        assert_eq!(any_txt.len(), expected);

        // "*" matches everything.
        let all = dir_h.list_dir(Some("*")).await.unwrap();
        assert_eq!(all.len(), 4);

        dir_h.close().await.unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn sharing_violation_maps_to_sharing() {
        use crate::fs::windows_dir::ERROR_SHARING_VIOLATION;
        assert!(matches!(
            io_to_smb(io::Error::from_raw_os_error(ERROR_SHARING_VIOLATION)),
            SmbError::Sharing
        ));
    }

    #[tokio::test]
    async fn directory_unlinks_while_open() {
        let td = tempdir().unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let h = backend.open(&p("d"), opts_open_dir()).await.unwrap().0;
        backend.unlink(&p("d")).await.unwrap();
        assert!(!td.path().join("d").exists());
        h.close().await.unwrap();
    }

    fn filetime(secs: u64) -> u64 {
        system_time_to_filetime(UNIX_EPOCH + Duration::from_secs(secs))
    }

    #[tokio::test]
    async fn creation_time_is_set_where_the_host_can() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let h = backend.open(&p("f.txt"), opts_create()).await.unwrap().0;
        let before = h.stat().await.unwrap();
        let t = filetime(1_557_126_489);
        h.set_times(FileTimes {
            creation_time: Some(t),
            ..FileTimes::default()
        })
        .await
        .unwrap();
        let after = h.stat().await.unwrap();
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(after.creation_time, t);
        } else {
            assert_eq!(after.creation_time, before.creation_time);
        }
        assert_eq!(after.last_write_time, before.last_write_time);
        h.close().await.unwrap();
    }

    #[tokio::test]
    async fn creation_time_does_not_block_the_other_times() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let h = backend.open(&p("f.txt"), opts_create()).await.unwrap().0;
        let created = filetime(1_557_126_489);
        let written = filetime(1_577_934_245);
        h.set_times(FileTimes {
            creation_time: Some(created),
            last_access_time: Some(written),
            last_write_time: Some(written),
            ..FileTimes::default()
        })
        .await
        .unwrap();
        let info = h.stat().await.unwrap();
        assert_eq!(info.last_write_time, written);
        assert_eq!(info.last_access_time, written);
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(info.creation_time, created);
        }
        h.close().await.unwrap();
    }

    #[tokio::test]
    async fn attributes_are_stored_where_the_host_keeps_them() {
        use crate::backend::{
            FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
            FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
        };
        let td = tempdir().unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        std::fs::write(td.path().join("f.txt"), b"x").unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        async fn listed(backend: &LocalFsBackend, name: &str) -> u32 {
            let root = backend
                .open(&SmbPath::root(), opts_open_dir())
                .await
                .unwrap()
                .0;
            let entries = root.list_dir(None).await.unwrap();
            root.close().await.unwrap();
            let entry = entries.into_iter().find(|e| e.info.name == name).unwrap();
            entry.info.attributes()
        }

        // A handle opened without attribute access sets them too.
        let others = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE;
        let h = backend.open(&p("f.txt"), opts_open_ro()).await.unwrap().0;
        for (set, windows, unix) in [
            (others, others, FILE_ATTRIBUTE_NORMAL),
            (
                FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN,
                FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN,
                FILE_ATTRIBUTE_READONLY,
            ),
            (0, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_NORMAL),
        ] {
            h.set_attributes(set).await.unwrap();
            let expected = if cfg!(windows) { windows } else { unix };
            assert_eq!(h.stat().await.unwrap().attributes(), expected, "{set:#x}");
            assert_eq!(listed(&backend, "f.txt").await, expected, "{set:#x} listed");
        }
        h.close().await.unwrap();

        let dir = backend.open(&p("d"), opts_open_dir()).await.unwrap().0;
        let set = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN;
        dir.set_attributes(set).await.unwrap();
        let expected = if cfg!(windows) {
            FILE_ATTRIBUTE_DIRECTORY | set
        } else {
            FILE_ATTRIBUTE_DIRECTORY
        };
        assert_eq!(dir.stat().await.unwrap().attributes(), expected);
        assert_eq!(listed(&backend, "d").await, expected);
        dir.set_attributes(0).await.unwrap();
        assert_eq!(
            dir.stat().await.unwrap().attributes(),
            FILE_ATTRIBUTE_DIRECTORY
        );
        dir.close().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_set_that_keeps_the_read_only_state_leaves_the_mode_alone() {
        use std::os::unix::fs::MetadataExt as _;
        let td = tempdir().unwrap();
        let path = td.path().join("f.txt");
        std::fs::write(&path, b"x").unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let h = backend.open(&p("f.txt"), opts_open_ro()).await.unwrap().0;
        let changed = || {
            let md = std::fs::metadata(&path).unwrap();
            (md.ctime(), md.ctime_nsec())
        };
        let before = changed();
        std::thread::sleep(Duration::from_millis(20));
        h.set_attributes(crate::backend::FILE_ATTRIBUTE_HIDDEN)
            .await
            .unwrap();
        assert_eq!(changed(), before);
        h.close().await.unwrap();
    }

    #[test]
    fn filetimes_before_1970_reach_the_host_clock() {
        for ft in [
            0,
            95_616_288_000_000_000,
            FILETIME_OFFSET - 1,
            FILETIME_OFFSET,
        ] {
            let t = filetime_to_system_time(ft).unwrap();
            assert_eq!(system_time_to_filetime(t), ft);
        }
        assert_eq!(
            filetime_to_system_time(95_616_288_000_000_000),
            UNIX_EPOCH.checked_sub(Duration::from_secs(2_082_844_800))
        );
    }

    #[test]
    fn filetime_round_trip() {
        let now = SystemTime::now();
        let ft = system_time_to_filetime(now);
        let back = filetime_to_system_time(ft).unwrap();
        let delta = now
            .duration_since(back)
            .or_else(|e| Ok::<_, std::time::SystemTimeError>(e.duration()))
            .unwrap();
        // 100ns granularity: round-trip should be sub-microsecond.
        assert!(delta < Duration::from_micros(1), "delta = {delta:?}");
    }

    #[test]
    fn full_disk_and_quota_map_to_their_statuses() {
        let full = io_to_smb(io::ErrorKind::StorageFull.into());
        assert_eq!(full.to_nt_status(), crate::ntstatus::STATUS_DISK_FULL);
        let quota = io_to_smb(io::ErrorKind::QuotaExceeded.into());
        assert_eq!(
            quota.to_nt_status(),
            crate::ntstatus::STATUS_DISK_QUOTA_EXCEEDED
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn volume_info_reports_the_host_volume() {
        let td = tempdir().unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let info = backend.volume_info().await.unwrap();
        let st = rustix::fs::statvfs(td.path()).unwrap();
        assert_eq!(info.total_allocation_units, st.f_blocks);
        let unit = info.allocation_unit();
        assert_eq!(unit, st.f_frsize);
        // Free space moves with other activity on the volume.
        let free_bytes = info.actual_available_allocation_units * unit;
        let host_free = st.f_bfree * st.f_frsize;
        assert!(
            free_bytes.abs_diff(host_free) <= 64 << 20,
            "{free_bytes} vs {host_free}"
        );
        assert!(info.caller_available_allocation_units <= info.actual_available_allocation_units);
        assert_ne!(info, VolumeInfo::default());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn listing_leaves_out_names_clients_cannot_open() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        let td = tempdir().unwrap();
        for name in [
            OsStr::new("ok.txt"),
            OsStr::new("a:b"),
            OsStr::new("star*"),
            OsStr::from_bytes(b"bad\xffutf8"),
        ] {
            std::fs::write(td.path().join(name), b"x").unwrap();
        }
        let long = "x".repeat(200) + "\u{e9}"; // 202 bytes, 201 UTF-16 units
        std::fs::write(td.path().join(&long), b"x").unwrap();

        let backend = LocalFsBackend::new(td.path()).unwrap();
        let dir = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;
        let mut names: Vec<String> = dir
            .list_dir(None)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.info.name)
            .collect();
        names.sort();
        let mut expected = vec!["ok.txt".to_string(), long];
        expected.sort();
        assert_eq!(names, expected);
        // Every listed name opens again.
        for name in &names {
            backend
                .open(&p(name), opts_open_ro())
                .await
                .unwrap()
                .0
                .close()
                .await
                .unwrap();
        }
        dir.close().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dir_is_empty_counts_unlisted_names() {
        let td = tempdir().unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let dir = backend.open(&p("d"), opts_open_dir()).await.unwrap().0;
        assert!(dir.dir_is_empty().await.unwrap());
        std::fs::write(td.path().join("d").join("a:b"), b"x").unwrap();
        assert!(dir.list_dir(None).await.unwrap().is_empty());
        assert!(!dir.dir_is_empty().await.unwrap());
        dir.close().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn link_count_reports_hard_links() {
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("a"), b"x").unwrap();
        std::fs::hard_link(td.path().join("a"), td.path().join("b")).unwrap();
        std::fs::create_dir_all(td.path().join("d").join("sub")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();

        let file = backend.open(&p("a"), opts_open_ro()).await.unwrap().0;
        assert_eq!(file.link_count().await.unwrap(), 2);
        std::fs::remove_file(td.path().join("a")).unwrap();
        std::fs::remove_file(td.path().join("b")).unwrap();
        assert_eq!(file.link_count().await.unwrap(), 0);
        file.close().await.unwrap();

        let dir = backend.open(&p("d"), opts_open_dir()).await.unwrap().0;
        assert_eq!(dir.link_count().await.unwrap(), 1);
        dir.close().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn listing_reports_symlinks_as_their_targets() {
        let td = tempdir().unwrap();
        std::fs::create_dir(td.path().join("real")).unwrap();
        std::os::unix::fs::symlink("real", td.path().join("link")).unwrap();
        std::os::unix::fs::symlink("missing", td.path().join("dangling")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();

        let root = backend
            .open(&SmbPath::root(), opts_open_dir())
            .await
            .unwrap()
            .0;
        let entries = root.list_dir(None).await.unwrap();
        let get = |name: &str| {
            entries
                .iter()
                .find(|e| e.info.name == name)
                .unwrap_or_else(|| panic!("{name} listed"))
                .info
                .clone()
        };
        let link = get("link");
        let opened = backend.open(&p("link"), opts_open_ro()).await.unwrap().0;
        let stat = opened.stat().await.unwrap();
        assert!(link.is_directory);
        assert_eq!(link.is_directory, stat.is_directory);
        assert_eq!(link.file_index, stat.file_index);
        assert!(!get("dangling").is_directory);
        opened.close().await.unwrap();
        root.close().await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_moved_parent_retries_the_listed_link_lookup() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let td = tempdir().unwrap();
        let sub = td.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(td.path().join("file"), b"data").unwrap();
        symlink("../file", sub.join("link")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        let root = &backend.root;
        let dir = Arc::new(root.open_dir("sub").unwrap());
        let listed = ListedDir {
            root,
            dir: &dir,
            hidden: None,
            hidden_name: None,
        };
        for replace in [false, true] {
            let target = listed
                .with_link("link", |path| {
                    if path.starts_with("sub") {
                        fs::rename(&sub, td.path().join("moved"))?;
                        if replace {
                            fs::create_dir(&sub)?;
                            fs::write(sub.join("link"), b"replacement")?;
                        }
                    }
                    root.metadata(path)
                })
                .unwrap();
            assert_eq!(target.len(), 4);
            if !replace {
                fs::rename(td.path().join("moved"), &sub).unwrap();
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn share_internal_symlink_listing_and_peek_streams() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let exe = std::env::current_exe().unwrap();
        let td = tempfile::tempdir_in(exe.parent().unwrap()).unwrap();
        let root = td.path().join("share");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir(root.join("otherdir")).unwrap();
        fs::write(root.join("target"), b"file contents").unwrap();
        fs::write(td.path().join("outside"), b"private").unwrap();
        symlink("../target", sub.join("link")).unwrap();
        symlink("../otherdir", sub.join("dirlink")).unwrap();
        symlink(td.path().join("outside"), sub.join("out")).unwrap();
        symlink("../../outside", sub.join("escape")).unwrap();
        symlink("../missing", sub.join("dangling")).unwrap();

        let backend = LocalFsBackend::new(&root).unwrap();
        let outside = LocalFsBackend::new(td.path()).unwrap();
        let caps = backend.capabilities();
        let stream: StreamName = "label".parse().unwrap();
        for (fs, name) in [
            (&backend, "target"),
            (&backend, "otherdir"),
            (&outside, "outside"),
        ] {
            let path = p(name);
            let (base, _) = fs.open(&path, opts_open_ro()).await.unwrap();
            if caps.extended_attributes {
                base.set_eas(&[crate::Ea::new("tag", name)]).await.unwrap();
            }
            if caps.named_streams {
                let (h, _) = fs
                    .open_stream(base, &path, &stream, opts_create())
                    .await
                    .unwrap();
                h.write(0, name.as_bytes()).await.unwrap();
                h.close().await.unwrap();
            }
        }
        #[cfg(target_os = "linux")]
        if caps.named_streams {
            symlink("../.smb-streams", sub.join("store")).unwrap();
            fs::hard_link(root.join("target"), root.join(".smb-streams/private")).unwrap();
            symlink("../.smb-streams/private", sub.join("record")).unwrap();
        }
        let (dir, _) = backend.open(&p("sub"), opts_open_dir()).await.unwrap();
        let streams = [(stream, 16)];
        for moved in [false, true] {
            if moved {
                fs::rename(&sub, root.join("moved")).unwrap();
                fs::create_dir(&sub).unwrap();
                fs::write(sub.join("link"), b"replacement").unwrap();
            }
            let entries = dir.list_dir(None).await.unwrap();
            let get = |name: &str| &entries.iter().find(|e| e.info.name == name).unwrap().info;
            for (name, target) in [("link", "target"), ("dirlink", "otherdir")] {
                let info = get(name);
                let (file, _) = backend.open(&p(target), opts_open_ro()).await.unwrap();
                let stat = file.stat().await.unwrap();
                assert_eq!(info.end_of_file, stat.end_of_file, "{name}");
                assert_eq!(info.is_directory, stat.is_directory);
                assert_eq!(info.file_index, stat.file_index);
                assert_eq!(info.unix_mode, stat.unix_mode);
                assert_eq!(info.read_only, stat.read_only);
                assert_eq!(info.ea_size, stat.ea_size);
                assert_eq!(info.ea_size > 0, caps.extended_attributes);
                if caps.named_streams {
                    let peek = dir.peek_streams(&[(name, &streams)]).await.unwrap();
                    assert_eq!(peek[0][0], Some((target.len() as u64, Bytes::from(target))));
                }
            }
            for name in ["out", "escape", "dangling"] {
                let info = get(name);
                assert_eq!(info.unix_mode.unwrap() & 0o170_000, 0o120_000, "{name}");
                assert_eq!(info.ea_size, 0);
            }
            if caps.named_streams {
                let requests = ["out", "escape", "dangling", "store", "record"]
                    .map(|name| (name, &streams[..]));
                let peek = dir.peek_streams(&requests).await.unwrap();
                assert_eq!(peek, vec![vec![None]; requests.len()]);
            }
            assert!(
                !entries
                    .iter()
                    .any(|e| matches!(e.info.name.as_str(), "store" | "record"))
            );
        }

        fs::rename(root.join("moved"), td.path().join("moved")).unwrap();
        fs::rename(td.path().join("outside"), td.path().join("target")).unwrap();
        let entries = dir.list_dir(Some("link")).await.unwrap();
        assert_eq!(entries[0].info.unix_mode.unwrap() & 0o170_000, 0o120_000);
        assert_eq!(entries[0].info.ea_size, 0);
        if caps.named_streams {
            assert_eq!(
                dir.peek_streams(&[("link", &streams)]).await.unwrap()[0][0],
                None
            );
        }
    }

    /// Makes a FIFO at `path`.
    #[cfg(unix)]
    pub(in crate::fs) fn mkfifo(path: &Path) {
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `path` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
    }

    /// Opens the FIFO at `path` for reading and for writing without
    /// blocking, and writes to it, so a thread stuck opening, reading or
    /// writing it returns.
    #[cfg(unix)]
    pub(in crate::fs) fn release(path: &Path) {
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::OpenOptionsExt as _;
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path);
        if let Ok(mut fifo) = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
        {
            let _ = fifo.write_all(b"x");
        }
        if let Ok(mut reader) = reader {
            let _ = reader.read(&mut [0; 64]);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_or_socket_in_place_of_a_checked_file_fails_as_changed_at_once() {
        let td = tempdir().unwrap();
        let fifo = td.path().join("fifo");
        mkfifo(&fifo);
        // A socket fails to open at all; a FIFO opens and is no file.
        let _socket = std::os::unix::net::UnixListener::bind(td.path().join("sock")).unwrap();
        let root = Arc::new(Dir::open_ambient_dir(td.path(), ambient_authority()).unwrap());
        for (name, opts) in [
            ("fifo", opts_open_ro()),
            ("fifo", opts_open_rw()),
            ("sock", opts_open_ro()),
        ] {
            let dir = Arc::clone(&root);
            let opened = spawn_blocking(move || {
                let name = Path::new(name);
                #[cfg_attr(not(target_os = "linux"), expect(unused_mut))]
                let mut results = vec![open_file(&dir, name, opts).map(|_| ())];
                #[cfg(target_os = "linux")]
                results.push(open_file_nofollow(&dir, name, opts).map(|_| ()));
                results
            });
            let Ok(opened) = tokio::time::timeout(Duration::from_secs(10), opened).await else {
                release(&fifo);
                panic!("the open of a FIFO blocked");
            };
            for result in opened.unwrap() {
                assert!(result.is_err_and(|e| is_changed(&e)), "{name}");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_read_only_file_refuses_writes_and_truncation() {
        use std::os::unix::fs::PermissionsExt;

        let td = tempdir().unwrap();
        let path = td.path().join("f");
        std::fs::write(&path, b"keep").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        for intent in [
            OpenIntent::Open,
            OpenIntent::OpenOrCreate,
            OpenIntent::Truncate,
            OpenIntent::OverwriteOrCreate,
        ] {
            let opts = OpenOptions {
                intent,
                write: matches!(intent, OpenIntent::Open | OpenIntent::OpenOrCreate),
                ..opts_open_ro()
            };
            assert!(matches!(
                backend.open(&p("f"), opts).await,
                Err(SmbError::AccessDenied)
            ));
            #[cfg(target_os = "linux")]
            {
                let name = Path::new("f");
                let denied = |e: io::Error| e.kind() == io::ErrorKind::PermissionDenied;
                assert!(open_file(&backend.root, name, opts).is_err_and(denied));
                assert!(open_file_nofollow(&backend.root, name, opts).is_err_and(denied));
            }
            assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        }
    }

    #[cfg(unix)]
    #[test]
    fn finish_file_open_checks_readonly_mode_on_the_open_descriptor() {
        use rustix::fs::{Mode, OFlags, fchmod, open};
        use std::os::unix::fs::PermissionsExt;

        let td = tempdir().unwrap();
        let path = td.path().join("f");
        std::fs::write(&path, b"keep").unwrap();
        for (action, write, denied) in [
            (OpenAction::Opened, true, true),
            (OpenAction::Opened, false, false),
            (OpenAction::Overwritten, false, true),
            (OpenAction::Created, true, false),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let fd = open(&path, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty()).unwrap();
            fchmod(&fd, Mode::from_raw_mode(0o444)).unwrap();
            let opts = OpenOptions {
                write,
                ..opts_open_ro()
            };
            let result = finish_file_open(&fd, opts, action);
            if denied {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            } else {
                result.unwrap();
            }
            assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_opened_file_is_left_in_blocking_mode() {
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("f"), b"x").unwrap();
        let root = Dir::open_ambient_dir(td.path(), ambient_authority()).unwrap();
        let (file, _) = open_file(&root, Path::new("f"), opts_open_rw()).unwrap();
        let flags = rustix::fs::fcntl_getfl(&file).unwrap();
        assert!(!flags.contains(rustix::fs::OFlags::NONBLOCK));
        #[cfg(target_os = "linux")]
        {
            let (file, _) = open_file_nofollow(&root, Path::new("f"), opts_open_rw()).unwrap();
            let flags = rustix::fs::fcntl_getfl(&file).unwrap();
            assert!(!flags.contains(rustix::fs::OFlags::NONBLOCK));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fifos_and_sockets_are_refused_for_every_intent() {
        let td = tempdir().unwrap();
        let fifo = td.path().join("fifo");
        mkfifo(&fifo);
        let _socket = std::os::unix::net::UnixListener::bind(td.path().join("sock")).unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        for name in ["fifo", "sock"] {
            for intent in [
                OpenIntent::Open,
                OpenIntent::OpenOrCreate,
                OpenIntent::Truncate,
                OpenIntent::OverwriteOrCreate,
            ] {
                for opts in [opts_open_ro(), opts_open_rw()] {
                    let (path, opts) = (p(name), OpenOptions { intent, ..opts });
                    let open = backend.open(&path, opts);
                    let Ok(opened) = tokio::time::timeout(Duration::from_secs(10), open).await
                    else {
                        release(&fifo);
                        panic!("the open of {name} blocked");
                    };
                    assert!(
                        matches!(opened, Err(SmbError::SpecialFile)),
                        "{name} {intent:?}"
                    );
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_open_against_a_file_lease_fails_as_shared_and_breaks_the_lease() {
        use libc::{F_GETLEASE, F_SETLEASE};
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("f"), b"x").unwrap();
        let backend = LocalFsBackend::new(td.path()).unwrap();
        for (lease, opts, breaks_to) in [
            (libc::F_WRLCK, opts_open_ro(), libc::F_RDLCK),
            (libc::F_RDLCK, opts_open_rw(), libc::F_UNLCK),
            (
                libc::F_RDLCK,
                OpenOptions {
                    intent: OpenIntent::Truncate,
                    ..opts_open_rw()
                },
                libc::F_UNLCK,
            ),
        ] {
            let holder = std::fs::File::open(td.path().join("f")).unwrap();
            let fd = std::os::fd::AsRawFd::as_raw_fd(&holder);
            // SAFETY: `fd` is open for the whole block; F_SETOWN 0 sends the
            // break signal to no process.
            unsafe {
                if libc::fcntl(fd, F_SETLEASE, lease) != 0 {
                    eprintln!("skipping: no file lease: {}", io::Error::last_os_error());
                    return;
                }
                assert_eq!(libc::fcntl(fd, libc::F_SETOWN, 0), 0);
            }
            let opened = backend.open(&p("f"), opts).await;
            assert!(matches!(opened, Err(SmbError::Sharing)), "{lease}");
            // SAFETY: as above.
            assert_eq!(
                unsafe { libc::fcntl(fd, F_GETLEASE) },
                breaks_to,
                "breaking"
            );
            // SAFETY: as above.
            assert_eq!(unsafe { libc::fcntl(fd, F_SETLEASE, libc::F_UNLCK) }, 0);
            let (file, _) = backend.open(&p("f"), opts).await.unwrap();
            file.close().await.unwrap();
            drop(holder);
        }
    }

    #[cfg(target_os = "linux")]
    mod copy_range {
        use super::*;
        use crate::tests::data::pattern;
        use rustix::io::Errno;

        #[tokio::test]
        async fn copies_a_range_between_files() {
            let td = tempdir().unwrap();
            let bytes = pattern(300_000, 0);
            std::fs::write(td.path().join("s"), &bytes).unwrap();
            std::fs::write(td.path().join("t"), [7u8; 10]).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let (s, t) = (open(&backend, "s").await, open(&backend, "t").await);
            let copied = backend.copy_range(&*s, 1000, &*t, 4, 250_000).await;
            assert_eq!(copied.unwrap(), 250_000);
            let mut expected = vec![7u8; 4];
            expected.extend_from_slice(&bytes[1000..251_000]);
            assert_eq!(std::fs::read(td.path().join("t")).unwrap(), expected);
        }

        #[tokio::test]
        async fn stops_at_the_end_of_the_source() {
            let td = tempdir().unwrap();
            let bytes = pattern(5000, 0);
            std::fs::write(td.path().join("s"), &bytes).unwrap();
            std::fs::write(td.path().join("t"), []).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let (s, t) = (open(&backend, "s").await, open(&backend, "t").await);
            let copied = backend.copy_range(&*s, 1000, &*t, 0, 10_000).await;
            assert_eq!(copied.unwrap(), 4000);
            assert_eq!(std::fs::read(td.path().join("t")).unwrap(), bytes[1000..]);
            assert_eq!(backend.copy_range(&*s, 6000, &*t, 0, 10).await.unwrap(), 0);
        }

        #[tokio::test]
        async fn a_target_past_its_end_gets_a_gap_of_zeros() {
            let td = tempdir().unwrap();
            let bytes = pattern(1000, 0);
            std::fs::write(td.path().join("s"), &bytes).unwrap();
            std::fs::write(td.path().join("t"), [7u8; 10]).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let (s, t) = (open(&backend, "s").await, open(&backend, "t").await);
            assert_eq!(
                backend.copy_range(&*s, 0, &*t, 5000, 1000).await.unwrap(),
                1000
            );
            let mut expected = vec![7u8; 10];
            expected.resize(5000, 0);
            expected.extend_from_slice(&bytes);
            assert_eq!(std::fs::read(td.path().join("t")).unwrap(), expected);
        }

        #[tokio::test]
        async fn overlapping_ranges_of_one_file_are_left_to_the_server() {
            let td = tempdir().unwrap();
            let bytes = pattern(10_000, 0);
            std::fs::write(td.path().join("f"), &bytes).unwrap();
            let short = pattern(3000, 0);
            std::fs::write(td.path().join("short"), &short).unwrap();
            let (a, b) = (
                LocalFsBackend::new(td.path()).unwrap(),
                LocalFsBackend::new(td.path()).unwrap(),
            );
            let (f, g) = (open(&a, "f").await, open(&b, "f").await);
            for (from, to) in [(0, 2048), (2048, 0), (0, 0)] {
                let copied = a.copy_range(&*f, from, &*g, to, 8192).await;
                assert!(matches!(copied, Err(SmbError::NotSupported)), "{from} {to}");
                assert_eq!(std::fs::read(td.path().join("f")).unwrap(), bytes);
            }

            // The kernel cuts this range at the end of the file, and the
            // part left does not overlap.
            let (s, r) = (open(&a, "short").await, open(&b, "short").await);
            let copied = a.copy_range(&*s, 0, &*r, 3500, 4096).await;
            assert!(matches!(copied, Err(SmbError::NotSupported)));
            assert_eq!(std::fs::read(td.path().join("short")).unwrap(), short);
        }

        #[tokio::test]
        async fn non_overlapping_ranges_of_one_file_are_left_to_the_server() {
            let td = tempdir().unwrap();
            let bytes = pattern(10_000, 0);
            std::fs::write(td.path().join("f"), &bytes).unwrap();
            let (a, b) = (
                LocalFsBackend::new(td.path()).unwrap(),
                LocalFsBackend::new(td.path()).unwrap(),
            );
            let (f, g) = (open(&a, "f").await, open(&b, "f").await);
            let copied = a.copy_range(&*f, 0, &*g, 20_000, 1000).await;
            assert!(matches!(copied, Err(SmbError::NotSupported)));
            assert_eq!(std::fs::read(td.path().join("f")).unwrap(), bytes);
        }

        #[tokio::test]
        async fn same_file_copy_and_extending_clone_skip_kernel_fastpath() {
            let td = tempdir().unwrap();
            let path = td.path().join("f");
            let mut bytes = pattern(8192, 0x23);
            std::fs::write(&path, &bytes).unwrap();
            std::fs::hard_link(&path, td.path().join("link")).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let source = open(&backend, "f").await;
            let target = open(&backend, "link").await;

            let copied = backend.copy_range(&*source, 0, &*target, 4096, 4096).await;
            let cloned = backend.clone_range(&*source, 0, &*target, 8192, 4096).await;
            assert!(
                matches!(copied, Err(SmbError::NotSupported))
                    && matches!(cloned, Err(SmbError::NotSupported)),
                "copy_range: {copied:?}, clone_range: {cloned:?}"
            );
            let overflow = backend
                .clone_range(&*source, 0, &*target, u64::MAX, 1)
                .await;
            assert!(matches!(overflow, Err(SmbError::NotSupported)));
            assert_eq!(std::fs::read(&path).unwrap(), bytes);

            copy_chunk_within_file(backend, "f", 0, 8192, 4096).await;
            bytes.extend_from_within(..4096);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }

        async fn copy_chunk_within_file(
            backend: LocalFsBackend,
            name: &str,
            from: u64,
            to: u64,
            len: u32,
        ) {
            use crate::access_mask::{FILE_READ_DATA, FILE_WRITE_DATA};
            use crate::proto::header::{Command, SMB2_HEADER_LEN};
            use crate::proto::messages::copychunk::{CopychunkResponse, RESUME_KEY_LEN};
            use crate::proto::messages::{
                CreateRequest, CreateResponse, Fsctl, IoctlRequest, IoctlResponse,
            };
            use crate::tests::peer::{Peer, status};
            use crate::{Share, SmbServer, ntstatus};

            let state = SmbServer::builder()
                .listen("127.0.0.1:0".parse().unwrap())
                .share(Share::new("home", backend).public())
                .build()
                .unwrap()
                .state();
            let mut peer = Peer::new(&state, false).await;
            let name = crate::utils::utf16le(name);
            let mut body = Vec::new();
            CreateRequest {
                structure_size: 57,
                security_flags: 0,
                requested_oplock_level: 0,
                impersonation_level: 2,
                smb_create_flags: 0,
                reserved: 0,
                desired_access: FILE_READ_DATA | FILE_WRITE_DATA,
                file_attributes: 0,
                share_access: 7,
                create_disposition: 1,
                create_options: 0,
                name_offset: 0x78,
                name_length: name.len() as u16,
                create_contexts_offset: 0,
                create_contexts_length: 0,
                name,
                create_contexts: Vec::new(),
            }
            .write_to(&mut body)
            .unwrap();
            let (_, reply) = peer.request(&state, Command::Create, &body).await;
            assert_eq!(status(&reply), ntstatus::STATUS_SUCCESS);
            let file_id = CreateResponse::parse(&reply[SMB2_HEADER_LEN..])
                .unwrap()
                .file_id;

            let mut ioctl = async |ctl_code, input: Vec<u8>| {
                let mut body = Vec::new();
                IoctlRequest {
                    structure_size: 57,
                    reserved: 0,
                    ctl_code,
                    file_id,
                    input_offset: 0x78,
                    input_count: input.len() as u32,
                    max_input_response: 0,
                    output_offset: 0,
                    output_count: 0,
                    max_output_response: 32,
                    flags: IoctlRequest::FLAG_IS_FSCTL,
                    reserved2: 0,
                    input,
                }
                .write_to(&mut body)
                .unwrap();
                let (_, reply) = peer.request(&state, Command::Ioctl, &body).await;
                assert_eq!(status(&reply), ntstatus::STATUS_SUCCESS);
                IoctlResponse::parse(&reply[SMB2_HEADER_LEN..])
                    .unwrap()
                    .output
            };
            let key = ioctl(Fsctl::SRV_REQUEST_RESUME_KEY, Vec::new()).await;
            let mut input = key[..RESUME_KEY_LEN].to_vec();
            input.extend_from_slice(&1u32.to_le_bytes());
            input.extend_from_slice(&[0; 4]);
            input.extend_from_slice(&from.to_le_bytes());
            input.extend_from_slice(&to.to_le_bytes());
            input.extend_from_slice(&len.to_le_bytes());
            input.extend_from_slice(&[0; 4]);
            let expected = CopychunkResponse {
                chunks_written: 1,
                chunk_bytes_written: 0,
                total_bytes_written: len,
            };
            assert_eq!(ioctl(Fsctl::SRV_COPYCHUNK, input).await, expected.encode());
            peer.drop_connection(&state).await;
        }

        /// Some kernels copy across filesystems; others refuse.
        #[tokio::test]
        async fn a_copy_across_filesystems_is_made_whole_or_left_to_the_server() {
            let Some((build, shm)) = crate::tests::filesystems::pair() else {
                return;
            };
            let bytes = pattern(100_000, 0);
            std::fs::write(build.path().join("s"), &bytes).unwrap();
            std::fs::write(shm.path().join("t"), []).unwrap();
            let (from, to) = (
                LocalFsBackend::new(build.path()).unwrap(),
                LocalFsBackend::new(shm.path()).unwrap(),
            );
            let (s, t) = (open(&from, "s").await, open(&to, "t").await);
            match to.copy_range(&*s, 0, &*t, 0, 100_000).await {
                Err(SmbError::NotSupported) => {
                    assert!(std::fs::read(shm.path().join("t")).unwrap().is_empty());
                }
                Ok(copied) => {
                    assert_eq!(copied, 100_000);
                    assert_eq!(std::fs::read(shm.path().join("t")).unwrap(), bytes);
                }
                other => panic!("{other:?}"),
            }
        }

        #[tokio::test]
        async fn a_handle_of_a_read_only_backend_is_not_copied_to() {
            let td = tempdir().unwrap();
            std::fs::write(td.path().join("s"), pattern(100, 0)).unwrap();
            std::fs::write(td.path().join("t"), []).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap().read_only();
            let (s, t) = (open_ro(&backend, "s").await, open_ro(&backend, "t").await);
            let copied = backend.copy_range(&*s, 0, &*t, 0, 100).await;
            assert!(matches!(copied, Err(SmbError::AccessDenied)));
            assert!(std::fs::read(td.path().join("t")).unwrap().is_empty());
        }

        #[tokio::test]
        async fn handles_that_are_not_files_of_this_backend_are_left_to_the_server() {
            let td = tempdir().unwrap();
            std::fs::write(td.path().join("f"), pattern(100, 0)).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let file = open(&backend, "f").await;
            let (dir, foreign) = dir_and_foreign(&backend).await;
            let copied = backend.copy_range(&*dir, 0, &*file, 0, 10).await;
            assert!(matches!(copied, Err(SmbError::NotSupported)), "{copied:?}");
            let copied = backend.copy_range(&*file, 0, &*dir, 0, 10).await;
            assert!(matches!(copied, Err(SmbError::NotSupported)), "{copied:?}");
            let copied = backend.copy_range(&*foreign, 0, &*file, 0, 10).await;
            assert!(matches!(copied, Err(SmbError::NotSameDevice)), "{copied:?}");
            let copied = backend.copy_range(&*file, 0, &*foreign, 0, 10).await;
            assert!(matches!(copied, Err(SmbError::NotSupported)), "{copied:?}");
        }

        #[test]
        fn copy_errors_without_a_kernel_path_are_not_supported() {
            for errno in [
                Errno::XDEV,
                Errno::OPNOTSUPP,
                Errno::NOSYS,
                Errno::INVAL,
                Errno::PERM,
                Errno::BADF,
            ] {
                assert!(
                    matches!(copy_error(errno), SmbError::NotSupported),
                    "{errno}"
                );
            }
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    mod clone_range {
        use super::*;
        use crate::tests::data::{allocation_unit, pattern};

        /// Whether the filesystem of `dir` is one that cannot clone.
        #[cfg(target_os = "linux")]
        fn cannot_clone(dir: &Path) -> bool {
            const EXT4_MAGIC: i128 = 0xEF53;
            const TMPFS_MAGIC: i128 = 0x0102_1994;

            let magic = i128::from(rustix::fs::statfs(dir).unwrap().f_type);
            matches!(magic, EXT4_MAGIC | TMPFS_MAGIC)
        }

        /// The name of the file system of the volume of `dir`.
        #[cfg(windows)]
        fn file_system(dir: &Path) -> String {
            let dir = Dir::open_ambient_dir(dir, ambient_authority()).unwrap();
            volume::volume_of(&dir).unwrap().1
        }

        /// Whether the filesystem of `dir` is one that cannot clone.
        #[cfg(windows)]
        fn cannot_clone(dir: &Path) -> bool {
            file_system(dir).eq_ignore_ascii_case("NTFS")
        }

        #[tokio::test]
        async fn clones_a_range_where_the_filesystem_can_and_says_so_where_it_cannot() {
            let td = tempdir().unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let unit = allocation_unit(&backend).await as usize;
            let bytes = pattern(4 * unit, 0);
            std::fs::write(td.path().join("s"), &bytes).unwrap();
            std::fs::write(td.path().join("t"), vec![0; 4 * unit]).unwrap();
            let (s, t) = (open(&backend, "s").await, open(&backend, "t").await);
            let (unit_len, two) = (unit as u64, 2 * unit as u64);
            let cloned = backend.clone_range(&*s, unit_len, &*t, two, two).await;
            let target = std::fs::read(td.path().join("t")).unwrap();
            if backend.capabilities().block_cloning {
                cloned.unwrap();
                assert_eq!(target[2 * unit..], bytes[unit..3 * unit]);
                assert_eq!(target[..2 * unit], vec![0; 2 * unit]);
            } else if cannot_clone(td.path()) {
                assert!(matches!(cloned, Err(SmbError::NotSupported)), "{cloned:?}");
                assert_eq!(target, vec![0; 4 * unit]);
            } else {
                eprintln!("skipping: {} may clone", td.path().display());
            }
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn an_unaligned_length_is_cloned_only_when_it_ends_both_files() {
            let td = tempdir().unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            if !backend.capabilities().block_cloning {
                eprintln!("skipping: {} does not clone", td.path().display());
                return;
            }
            let unit = allocation_unit(&backend).await as usize;
            let size = 3 * unit + 1000;
            std::fs::write(td.path().join("s"), pattern(size, 0)).unwrap();
            std::fs::write(td.path().join("same"), vec![0; size]).unwrap();
            std::fs::write(td.path().join("longer"), vec![0; 4 * unit]).unwrap();
            let s = open(&backend, "s").await;
            let longer = open(&backend, "longer").await;
            let cloned = backend.clone_range(&*s, 0, &*longer, 0, size as u64).await;
            assert!(
                matches!(cloned, Err(SmbError::InvalidParameter)),
                "{cloned:?}"
            );
            let same = open(&backend, "same").await;
            backend
                .clone_range(&*s, 0, &*same, 0, size as u64)
                .await
                .unwrap();
            assert_eq!(
                std::fs::read(td.path().join("same")).unwrap(),
                pattern(size, 0)
            );
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn a_filesystem_that_cannot_clone_reports_no_block_cloning() {
            let Some((build, shm)) = crate::tests::filesystems::pair() else {
                return;
            };
            for dir in [build.path(), shm.path()] {
                if cannot_clone(dir) {
                    let backend = LocalFsBackend::new(dir).unwrap();
                    assert!(!backend.capabilities().block_cloning, "{}", dir.display());
                } else {
                    eprintln!("skipping: {} may clone", dir.display());
                }
            }
        }

        #[tokio::test]
        async fn a_clone_of_no_bytes_changes_nothing() {
            let td = tempdir().unwrap();
            std::fs::write(td.path().join("s"), pattern(8192, 0)).unwrap();
            std::fs::write(td.path().join("t"), [0u8; 8192]).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let (s, t) = (open(&backend, "s").await, open(&backend, "t").await);
            backend.clone_range(&*s, 0, &*t, 0, 0).await.unwrap();
            assert_eq!(std::fs::read(td.path().join("t")).unwrap(), [0; 8192]);
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn a_clone_across_filesystems_is_refused_with_nothing_changed() {
            let Some((build, shm)) = crate::tests::filesystems::pair() else {
                return;
            };
            std::fs::write(build.path().join("s"), pattern(8192, 0)).unwrap();
            std::fs::write(shm.path().join("t"), [0u8; 8192]).unwrap();
            let (from, to) = (
                LocalFsBackend::new(build.path()).unwrap(),
                LocalFsBackend::new(shm.path()).unwrap(),
            );
            let (s, t) = (open(&from, "s").await, open(&to, "t").await);
            let cloned = to.clone_range(&*s, 0, &*t, 0, 4096).await;
            assert!(matches!(cloned, Err(SmbError::NotSameDevice)), "{cloned:?}");
            assert_eq!(std::fs::read(shm.path().join("t")).unwrap(), [0; 8192]);
        }

        #[tokio::test]
        async fn a_read_only_backend_reports_no_block_cloning_and_does_not_clone() {
            let td = tempdir().unwrap();
            std::fs::write(td.path().join("s"), pattern(8192, 0)).unwrap();
            std::fs::write(td.path().join("t"), [0u8; 8192]).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap().read_only();
            assert!(!backend.capabilities().block_cloning);
            let (s, t) = (open_ro(&backend, "s").await, open_ro(&backend, "t").await);
            let cloned = backend.clone_range(&*s, 0, &*t, 0, 4096).await;
            assert!(matches!(cloned, Err(SmbError::AccessDenied)), "{cloned:?}");
        }

        #[tokio::test]
        async fn handles_that_are_not_files_of_this_backend_are_not_cloned() {
            let td = tempdir().unwrap();
            std::fs::write(td.path().join("f"), pattern(8192, 0)).unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let file = open(&backend, "f").await;
            let (dir, foreign) = dir_and_foreign(&backend).await;
            let cloned = backend.clone_range(&*foreign, 0, &*file, 0, 4096).await;
            assert!(matches!(cloned, Err(SmbError::NotSameDevice)), "{cloned:?}");
            for (src, dst) in [(&file, &foreign), (&file, &dir), (&dir, &file)] {
                let cloned = backend.clone_range(&**src, 0, &**dst, 0, 4096).await;
                assert!(matches!(cloned, Err(SmbError::NotSupported)), "{cloned:?}");
            }
        }

        #[cfg(windows)]
        #[tokio::test]
        async fn block_cloning_follows_the_file_system_of_the_share_root() {
            let td = tempdir().unwrap();
            let backend = LocalFsBackend::new(td.path()).unwrap();
            let cloning = backend.capabilities().block_cloning;
            match file_system(td.path()).to_ascii_uppercase().as_str() {
                "NTFS" => assert!(!cloning),
                "REFS" => assert!(cloning),
                other => eprintln!("skipping: {} is on {other}", td.path().display()),
            }
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn clone_errors_are_told_apart() {
            use rustix::io::Errno;

            assert!(matches!(
                clone_error(Errno::INVAL),
                SmbError::InvalidParameter
            ));
            assert!(matches!(
                clone_error(Errno::OPNOTSUPP),
                SmbError::NotSupported
            ));
        }
    }
}
