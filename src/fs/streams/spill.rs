//! The store for named streams that do not fit in an extended attribute.
//!
//! The store is a directory, `.smb-streams` in the share root unless the
//! embedder names one outside the share, with a file `store-id` holding a
//! random id. It holds one entry per file with spilled streams: a
//! directory named by a random 128-bit id in hex, with one file per
//! stream, named by the hex of the stream name's UTF-8, and a file `owner`
//! holding the entry's record. The file keeps the same record in its
//! extended attribute `user.smb-server.streams`: the entry id, the store
//! id, and the identity of the file the entry was made for, its file
//! handle where the filesystem gives one, else its inode number and birth
//! time.
//!
//! A file carrying another file's record shares its spilled streams.
//! A write to the copy's spilled streams gives it a separate entry, as
//! does a sweep that finds both files. A file restored from backup with
//! a new identity also counts as a copy.
//!
//! A record from another store, or one that differs from the entry's
//! `owner` file, stays untouched. The file keeps its streams in extended
//! attributes only. If this store has lost the entry a record names, the
//! next spill creates a new entry.
//!
//! The store, its entries and their files are opened one name at a time
//! without following symlinks, and used only when they belong to the
//! server's user and give no access to group or others; a stream file
//! with more than one link is refused.
//!
//! [`Store::sweep`] removes an entry only once two sweeps in a row found no
//! record naming it and nothing used it in between, so a file that was
//! moved while a sweep walked the share keeps its streams. Requests that
//! use the store wait while the second part of a sweep goes over the
//! store's entries, for as long as that pass takes.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, Weak};

use cap_std::fs::Dir;
use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags, XattrFlags};
use rustix::io::Errno;
use tracing::{debug, warn};

use crate::stream::StreamName;
#[cfg(test)]
use crate::tests::faulty::{BLOCK_RENAME_BACK, FAIL_RENAME_SYNC};

/// Name of the store in the share root.
pub(in crate::fs) const STORE_NAME: &str = ".smb-streams";

/// The extended attribute that holds a file's record.
pub(super) const RECORD_ATTR: &str = "user.smb-server.streams";

/// The file in an entry that holds its record.
const OWNER_FILE: &str = "owner";

/// The file in an entry that a sweep leaves when it finds no record naming
/// the entry; the next sweep removes the entry if the file is still there.
const UNREFERENCED: &str = "unreferenced";

/// The file in the store that holds its random id, which records made for
/// it carry.
const STORE_ID_FILE: &str = "store-id";

/// Version of the record layout.
const RECORD_VERSION: u8 = 1;

/// Prefix of a stream file while it is written, and of one a rename set
/// aside.
const ASIDE: char = '~';

/// Longest name in a directory (NAME_MAX).
const MAX_FILE_NAME: usize = 255;

/// Longest stream a rename to or from the default stream copies when the
/// filesystem cannot clone it.
pub(in crate::fs) const MAX_COPY: u64 = 64 << 20;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The effective user id of the server.
fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// A store, entry or stream file that is not private to the server's user,
/// or not what this server makes.
#[derive(Debug)]
struct NotPrivate;

impl std::fmt::Display for NotPrivate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not private to the server's user")
    }
}

impl std::error::Error for NotPrivate {}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, NotPrivate)
}

/// True if `e` is a refusal of something not private to the server, or
/// not a directory or file where one should be: not something this server
/// made.
pub(super) fn not_ours(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<NotPrivate>())
        || matches!(
            e.raw_os_error().map(Errno::from_raw_os_error),
            Some(Errno::LOOP | Errno::NOTDIR | Errno::ISDIR)
        )
}

/// The error for a file whose record belongs to someone else: its
/// streams cannot move to this store.
fn foreign() -> io::Error {
    io::ErrorKind::StorageFull.into()
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// What a record says identifies a file: kind 1 is a file handle (type,
/// then handle bytes), kind 0 an inode number and birth time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Identity(Vec<u8>);

/// A record: the entry id, the id of the store it is in, the layout
/// version, then the identity of the file it was made for. A sweep reads
/// the first 16 bytes of any record as the id of an entry it keeps.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Record {
    id: [u8; 16],
    store: [u8; 16],
    of: Identity,
}

impl Record {
    fn encode(&self) -> Vec<u8> {
        let mut out = self.id.to_vec();
        out.extend_from_slice(&self.store);
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.of.0);
        out
    }

    fn decode(value: &[u8]) -> Option<Self> {
        let (id, rest) = value.split_at_checked(16)?;
        let (store, rest) = rest.split_at_checked(16)?;
        let (&version, of) = rest.split_first()?;
        if version != RECORD_VERSION {
            return None;
        }
        let valid = match of.first()? {
            0 => of.len() == 1 + 8 + 8 + 4,
            1 => of.len() > 1 + 4 && of.len() <= 1 + 4 + 128,
            _ => false,
        };
        valid.then(|| Self {
            id: id.try_into().unwrap(),
            store: store.try_into().unwrap(),
            of: Identity(of.to_vec()),
        })
    }

    fn dir_name(&self) -> String {
        hex(&self.id)
    }
}

/// The identity of the file `fd` is open on.
fn identity_of(fd: &impl AsFd) -> io::Result<Identity> {
    if let Some(handle) = file_handle(fd) {
        return Ok(handle);
    }
    let st = rustix::fs::statx(
        fd,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::INO | StatxFlags::BTIME,
    )?;
    let (secs, nanos) = if st.stx_mask & StatxFlags::BTIME.bits() != 0 {
        (st.stx_btime.tv_sec, st.stx_btime.tv_nsec)
    } else {
        (0, 0)
    };
    let mut out = vec![0];
    out.extend_from_slice(&st.stx_ino.to_le_bytes());
    out.extend_from_slice(&secs.to_le_bytes());
    out.extend_from_slice(&nanos.to_le_bytes());
    Ok(Identity(out))
}

/// The file handle of the file `fd` is open on, which tells files apart
/// across inode reuse and snapshots where the filesystem gives one.
fn file_handle(fd: &impl AsFd) -> Option<Identity> {
    #[repr(C)]
    struct Handle {
        bytes: u32,
        kind: i32,
        data: [u8; 128],
    }
    let mut handle = Handle {
        bytes: 128,
        kind: 0,
        data: [0; 128],
    };
    let mut mount_id = 0;
    // SAFETY: `handle` starts with the header of `struct file_handle` and
    // has room for MAX_HANDLE_SZ bytes after it, as `bytes` says; the path
    // is a NUL-terminated empty string.
    let rc = unsafe {
        libc::name_to_handle_at(
            fd.as_fd().as_raw_fd(),
            c"".as_ptr(),
            (&raw mut handle).cast(),
            &mut mount_id,
            libc::AT_EMPTY_PATH,
        )
    };
    let len = handle.bytes as usize;
    if rc != 0 || len == 0 || len > handle.data.len() {
        return None;
    }
    let mut out = vec![1];
    out.extend_from_slice(&handle.kind.to_le_bytes());
    out.extend_from_slice(&handle.data[..len]);
    Some(Identity(out))
}

/// The record of the file `fd` is open on.
enum Found {
    None,
    /// A record this server cannot read.
    Unreadable,
    Record(Record),
}

fn read_record(fd: &impl AsFd) -> io::Result<Found> {
    let mut buf = [0u8; 256];
    match rustix::fs::fgetxattr(fd, RECORD_ATTR, &mut buf[..]) {
        Ok(len) => Ok(Record::decode(&buf[..len]).map_or(Found::Unreadable, Found::Record)),
        Err(Errno::NODATA | Errno::NOTSUP) => Ok(Found::None),
        Err(Errno::RANGE) => Ok(Found::Unreadable),
        Err(e) => Err(e.into()),
    }
}

fn write_record(fd: &File, record: &Record, flags: XattrFlags) -> io::Result<()> {
    #[cfg(test)]
    if flags == XattrFlags::REPLACE
        && FAIL_RECORD_UPDATE.swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        return Err(Errno::NOSPC.into());
    }
    Ok(rustix::fs::fsetxattr(
        fd,
        RECORD_ATTR,
        &record.encode(),
        flags,
    )?)
}

fn new_id() -> io::Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(id)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty()
        || !s.len().is_multiple_of(2)
        || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&s[at..at + 2], 16).ok())
        .collect()
}

pub(super) fn can_spill(stream: &StreamName) -> bool {
    // Room for the prefixes of a file being written or set aside.
    stream.as_str().len() * 2 + 2 <= MAX_FILE_NAME
}

/// The name of the file that holds the stream `stream`. A name too long
/// for one cannot be spilled, which stops the stream from growing.
fn file_name(stream: &StreamName) -> io::Result<String> {
    if !can_spill(stream) {
        return Err(Errno::NOSPC.into());
    }
    Ok(hex(stream.as_str().as_bytes()))
}

/// The stream a file in a store entry holds, if its name is one.
fn stream_of(file_name: &str) -> Option<StreamName> {
    String::from_utf8(unhex(file_name)?).ok()?.parse().ok()
}

// ---------------------------------------------------------------------------
// Checked opens
// ---------------------------------------------------------------------------

/// Fails unless what `fd` is open on belongs to the server's user and
/// gives no access to group or others.
fn check_private(fd: &impl AsFd) -> io::Result<(u64, u64)> {
    let st = rustix::fs::fstat(fd)?;
    if st.st_uid != euid() || st.st_mode & 0o077 != 0 {
        return Err(refused());
    }
    Ok((st.st_dev, st.st_ino))
}

/// Opens the directory `name` in `parent` without following a symlink,
/// made with mode 0700 first with `create`. `None` if it is missing.
fn open_dir(parent: &impl AsFd, name: impl AsRef<OsStr>, create: bool) -> io::Result<Option<Dir>> {
    let name = name.as_ref();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let open = || rustix::fs::openat(parent, name, flags, Mode::empty());
    let fd = match open() {
        Ok(fd) => fd,
        Err(Errno::NOENT) if create => {
            match rustix::fs::mkdirat(parent, name, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            open()?
        }
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(Some(Dir::from_std_file(File::from(fd))))
}

struct PrivateDir {
    dir: Dir,
    key: (u64, u64),
}

/// Opens the private directory `name` in `parent`, as [`open_dir`] does.
fn open_private_dir(
    parent: &impl AsFd,
    name: &str,
    create: bool,
) -> io::Result<Option<PrivateDir>> {
    let Some(dir) = open_dir(parent, name, create)? else {
        return Ok(None);
    };
    let key = check_private(&dir)?;
    Ok(Some(PrivateDir { dir, key }))
}

fn open_entry(parent: &Dir, name: &str) -> io::Result<Option<Dir>> {
    Ok(open_private_dir(parent, name, false)?.map(|entry| entry.dir))
}

/// Opens the file `name` in the entry `dir` without following a symlink,
/// and fails unless it is a private regular file with one link.
fn open_file(dir: &Dir, name: &str, flags: OFlags) -> io::Result<File> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file = File::from(rustix::fs::openat(
        dir,
        name,
        flags,
        Mode::RUSR | Mode::WUSR,
    )?);
    let md = file.metadata()?;
    if !md.is_file() || md.nlink() != 1 {
        return Err(refused());
    }
    check_private(&file)?;
    Ok(file)
}

fn exists(dir: &impl AsFd, name: &str) -> bool {
    rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

/// Removes the file `name` in `dir`, if it is there.
fn remove_if_there(dir: &impl AsFd, name: &str) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Fills `to` from `from`: a clone where the filesystem can make one,
/// else a copy, of at most `limit` bytes when given.
pub(in crate::fs) fn fill(to: &File, from: &File, limit: Option<u64>) -> io::Result<u64> {
    let len = from.metadata()?.len();
    if rustix::fs::ioctl_ficlone(to, from).is_ok() {
        return Ok(len);
    }
    if limit.is_some_and(|limit| len > limit) {
        return Err(io::ErrorKind::StorageFull.into());
    }
    to.set_len(0)?;
    let mut buf = vec![0; 1 << 16];
    let mut at = 0u64;
    loop {
        let n = from.read_at(&mut buf, at)?;
        if n == 0 {
            to.set_len(at)?;
            return Ok(at);
        }
        to.write_all_at(&buf[..n], at)?;
        at += n as u64;
    }
}

/// The streams the entry `dir` holds, at most `max`.
fn names(dir: &Dir, max: usize) -> io::Result<Vec<StreamName>> {
    let mut out = Vec::new();
    for entry in dir.entries()? {
        if out.len() == max {
            break;
        }
        if let Some(stream) = entry?.file_name().to_str().and_then(stream_of) {
            out.push(stream);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The sweep lock
// ---------------------------------------------------------------------------

/// Held shared by every use of a store, and exclusively by a sweep while
/// it copies or removes entries. All backends in the process that use
/// the same store directory share this lock.
#[derive(Default)]
struct SweepLock {
    // A second walk must see the entries created during the first sweep.
    sweep: Mutex<()>,
    state: Mutex<(usize, bool)>,
    changed: Condvar,
}

/// The sweep locks of the stores in use, by device and inode.
type SweepLocks = Mutex<HashMap<(u64, u64), Weak<SweepLock>>>;

static SWEEP_LOCKS: LazyLock<SweepLocks> = LazyLock::new(Mutex::default);

fn sweep_lock(key: (u64, u64)) -> Arc<SweepLock> {
    let mut locks = lock(&SWEEP_LOCKS);
    locks.retain(|_, l| l.strong_count() > 0);
    if let Some(found) = locks.get(&key).and_then(Weak::upgrade) {
        return found;
    }
    let made = Arc::new(SweepLock::default());
    locks.insert(key, Arc::downgrade(&made));
    made
}

struct Shared(Arc<SweepLock>);

impl Shared {
    fn take(lock: Arc<SweepLock>) -> Self {
        let mut state = self::lock(&lock.state);
        while state.1 {
            state = lock
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.0 += 1;
        drop(state);
        Self(lock)
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.0 -= 1;
        drop(state);
        self.0.changed.notify_all();
    }
}

struct Exclusive(Arc<SweepLock>);

impl Exclusive {
    fn take(lock: Arc<SweepLock>) -> Self {
        let mut state = self::lock(&lock.state);
        while state.1 {
            state = lock
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        // New users wait from here on, so the ones in flight finish.
        state.1 = true;
        while state.0 > 0 {
            state = lock
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(state);
        Self(lock)
    }
}

impl Drop for Exclusive {
    fn drop(&mut self) {
        lock(&self.0.state).1 = false;
        self.0.changed.notify_all();
    }
}

// ---------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------

/// The stream store of one backend.
pub(in crate::fs) struct Store {
    at: At,
    /// Device and inode of the store directory, once it exists.
    key: Mutex<Option<(u64, u64)>>,
    /// The store and its id exist.
    prepared: std::sync::atomic::AtomicBool,
}

enum At {
    /// `.smb-streams` in the share root.
    Share(Arc<Dir>),
    /// A directory the embedder named.
    Dir(Dir),
}

/// The store directory, open and in use: entries are not removed while it
/// is held.
pub(super) struct Held {
    pub(super) store: StoreDir,
    _shared: Shared,
}

pub(super) struct StoreDir {
    dir: Dir,
    /// The store's id, which its records carry.
    id: [u8; 16],
}

/// The spilled streams of one file: the store entry they are in and their
/// names, spelled as stored. Valid while the [`Held`] it came from is.
pub(in crate::fs) struct Spilled {
    pub(in crate::fs) dir: Dir,
    pub(in crate::fs) names: Vec<StreamName>,
}

pub(super) enum Lookup {
    None,
    Refused,
    Entry(Spilled),
}

pub(super) struct Created<'a> {
    entry: Spilled,
    fresh: Option<NewEntry<'a>>,
}

struct NewEntry<'a> {
    store: &'a Dir,
    record: Record,
    previous: Option<Record>,
}

impl Created<'_> {
    /// Free the record's attribute space before restoring a replaced stream.
    pub(super) fn rollback(self, fd: &File, stream: &StreamName) -> io::Result<()> {
        self.entry.remove(stream)?;
        let Some(fresh) = self.fresh else {
            return Ok(());
        };
        if !matches!(read_record(fd)?, Found::Record(current) if current == fresh.record) {
            return Err(Errno::AGAIN.into());
        }
        match fresh.previous {
            Some(previous) => write_record(fd, &previous, XattrFlags::REPLACE)?,
            None => rustix::fs::fremovexattr(fd, RECORD_ATTR)?,
        }
        self.entry.dir.remove_file(OWNER_FILE)?;
        fresh.store.remove_dir(fresh.record.dir_name())
    }
}

/// What the record of a file means to this store.
enum Standing {
    /// No record.
    None,
    /// A record for another store or one this server cannot use.
    Foreign,
    /// This store's entry or owner file failed the privacy check.
    Refused,
    /// A record of this store naming an entry it no longer has.
    Lost(Record),
    /// A verified record and the identity of the file carrying it.
    Entry {
        dir: Dir,
        record: Record,
        identity: Identity,
    },
}

/// The id of the store `dir`. A store without one takes the id its
/// entries' records carry, or a new one when it has no entries; a store
/// whose id file cannot be read, or whose entries disagree, is not used.
fn store_id(dir: &Dir) -> io::Result<[u8; 16]> {
    for _ in 0..2 {
        let mut id = [0; 16];
        let invalid_length = match open_file(dir, STORE_ID_FILE, OFlags::RDONLY) {
            Ok(file) => match file.read_exact_at(&mut id, 0) {
                Ok(()) if file.read_at(&mut [0], id.len() as u64)? == 0 => return Ok(id),
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => true,
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let from_entries = id_of_entries(dir)?;
        if invalid_length {
            // Replacing an invalid id would orphan entries that refer to it.
            if from_entries.is_some() {
                return Err(refused());
            }
            remove_if_there(dir, STORE_ID_FILE)?;
        }
        let id = match from_entries {
            Some(id) => id,
            None => new_id()?,
        };
        publish_store_id(dir, &id)?;
    }
    Err(refused())
}

/// Writes `id` as the id of the store `dir`, unless another backend did
/// first: through a temporary file renamed into place without replacing
/// one, or, on a filesystem without that rename, by creating the file.
fn publish_store_id(dir: &Dir, id: &[u8; 16]) -> io::Result<()> {
    let temp = format!("{ASIDE}{STORE_ID_FILE}");
    remove_if_there(dir, &temp)?;
    let file = open_file(dir, &temp, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
    file.write_all_at(id, 0)?;
    file.sync_all()?;
    #[cfg(test)]
    let forced = NO_RENAME_NOREPLACE.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(test))]
    let forced = false;
    let renamed = if forced {
        Err(Errno::INVAL)
    } else {
        rustix::fs::renameat_with(
            dir,
            &temp,
            dir,
            STORE_ID_FILE,
            rustix::fs::RenameFlags::NOREPLACE,
        )
    };
    match renamed {
        Ok(()) => return Ok(rustix::fs::fsync(dir)?),
        Err(Errno::EXIST) => return remove_if_there(dir, &temp),
        Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => remove_if_there(dir, &temp)?,
        Err(e) => {
            let _ = remove_if_there(dir, &temp);
            return Err(e.into());
        }
    }
    match open_file(
        dir,
        STORE_ID_FILE,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
    ) {
        Ok(file) => {
            file.write_all_at(id, 0)?;
            file.sync_all()?;
            Ok(rustix::fs::fsync(dir)?)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
pub(super) static FAIL_RECORD_UPDATE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(super) static SWEEP_PAUSE: Mutex<Option<std::sync::mpsc::Sender<std::sync::mpsc::Sender<()>>>> =
    Mutex::new(None);

#[cfg(test)]
fn pause_sweep() {
    let pause = lock(&SWEEP_PAUSE).clone();
    if let Some(pause) = pause {
        let (resume, wait) = std::sync::mpsc::channel();
        pause.send(resume).unwrap();
        wait.recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
    }
}

/// Makes [`publish_store_id`] act as on a filesystem without
/// RENAME_NOREPLACE.
#[cfg(test)]
pub(in crate::fs) static NO_RENAME_NOREPLACE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The store id the records of the entries of the store `dir` carry, if
/// it has any; they must all carry the same. An entry with no `owner` and
/// no streams, as a crash while it was made leaves one, is left out.
fn id_of_entries(dir: &Dir) -> io::Result<Option<[u8; 16]>> {
    let mut found = None;
    for entry in dir.entries()? {
        let name = entry?.file_name();
        let Some(name) = name
            .to_str()
            .filter(|n| unhex(n).is_some_and(|id| id.len() == 16))
        else {
            continue;
        };
        let Some(entry) = open_entry(dir, name)? else {
            continue;
        };
        let mut stored = Vec::new();
        match open_file(&entry, OWNER_FILE, OFlags::RDONLY) {
            Ok(mut owner) => {
                io::Read::read_to_end(&mut owner, &mut stored)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if names(&entry, 1)?.is_empty() {
                    continue;
                }
                return Err(refused());
            }
            Err(e) => return Err(e),
        }
        let store = Record::decode(&stored).ok_or_else(refused)?.store;
        if found.is_some_and(|found| found != store) {
            return Err(refused());
        }
        found = Some(store);
    }
    Ok(found)
}

fn dir_key(dir: &impl AsFd) -> io::Result<(u64, u64)> {
    let st = rustix::fs::fstat(dir)?;
    Ok((st.st_dev, st.st_ino))
}

impl Store {
    pub(in crate::fs) fn in_share(root: Arc<Dir>) -> io::Result<Self> {
        let store = Self {
            at: At::Share(root),
            key: Mutex::new(None),
            prepared: Default::default(),
        };
        store.key()?;
        Ok(store)
    }

    /// The store in `dir`, which must be private to the server's user and
    /// lie outside `root`, the share root.
    pub(in crate::fs) fn at(dir: Dir, root: &Dir) -> io::Result<Self> {
        let PrivateDir { dir, key } =
            open_private_dir(&dir, ".", false)?.ok_or(io::ErrorKind::NotFound)?;
        let root_key = dir_key(root)?;
        let mut at = key;
        let mut up = File::from(dir.as_fd().try_clone_to_owned()?);
        loop {
            if at == root_key {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the stream store lies in the share",
                ));
            }
            let parent = File::from(rustix::fs::openat(
                &up,
                "..",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let parent_key = dir_key(&parent)?;
            if parent_key == at {
                break;
            }
            (up, at) = (parent, parent_key);
        }
        Ok(Self {
            at: At::Dir(dir),
            key: Mutex::new(Some(key)),
            prepared: Default::default(),
        })
    }

    /// True once [`Store::prepare`] made the store.
    pub(in crate::fs) fn prepared(&self) -> bool {
        self.prepared.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Makes the store and its id, if they are missing.
    pub(in crate::fs) fn prepare(&self) {
        match self.hold(true) {
            Ok(_) => self
                .prepared
                .store(true, std::sync::atomic::Ordering::Release),
            Err(e) => warn_unusable(&e),
        }
    }

    /// The name the store takes in the share root, if it is there.
    pub(in crate::fs) fn hidden_name(&self) -> Option<&'static str> {
        matches!(self.at, At::Share(_)).then_some(STORE_NAME)
    }

    /// The name the store takes in `dir` when `dir` is the share root it
    /// lies in.
    pub(in crate::fs) fn hidden_in(&self, dir: &impl AsFd) -> io::Result<Option<&'static str>> {
        let At::Share(root) = &self.at else {
            return Ok(None);
        };
        Ok((dir_key(dir)? == dir_key(&**root)?).then_some(STORE_NAME))
    }

    /// The store directory, made with `create`, checked private. `None`
    /// if it is missing.
    fn dir(&self, create: bool) -> io::Result<Option<PrivateDir>> {
        let dir = match &self.at {
            At::Share(root) => self.share_dir(root, create)?,
            At::Dir(dir) => {
                let dir = dir.try_clone()?;
                let key = check_private(&dir)?;
                Some(PrivateDir { dir, key })
            }
        };
        if let Some(dir) = &dir {
            *lock(&self.key) = Some(dir.key);
        }
        Ok(dir)
    }

    /// The store in the share root `root`, made on disk, the root's entry
    /// for it included, with `create`.
    fn share_dir(&self, root: &Dir, create: bool) -> io::Result<Option<PrivateDir>> {
        let open = |create| {
            open_private_dir(root, STORE_NAME, create).map_err(|e| {
                // A private store can temporarily lose owner access.
                if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM))
                    && let Ok(st) = rustix::fs::statat(root, STORE_NAME, AtFlags::SYMLINK_NOFOLLOW)
                    && (st.st_uid != euid()
                        || st.st_mode & 0o077 != 0
                        || !rustix::fs::FileType::from_raw_mode(st.st_mode).is_dir())
                {
                    return refused();
                }
                e
            })
        };
        if let Some(dir) = open(false)? {
            return Ok(Some(dir));
        }
        if !create {
            return Ok(None);
        }
        let dir = open(true)?;
        rustix::fs::fsync(super::super::local::dir_as_file(root)?)?;
        Ok(dir)
    }

    /// Device and inode of the store directory, if it exists.
    pub(in crate::fs) fn key(&self) -> io::Result<Option<(u64, u64)>> {
        if let Some(key) = *lock(&self.key) {
            return Ok(Some(key));
        }
        match self.dir(false) {
            Ok(dir) => Ok(dir.map(|dir| dir.key)),
            Err(e) if not_ours(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // A store readable by others cannot serve streams. Its private entry
    // can still rule out a name without opening any stream or changing the store.
    pub(super) fn check_absent(
        &self,
        fd: &File,
        stream: &StreamName,
        limit: usize,
    ) -> io::Result<()> {
        let record = match read_record(fd)? {
            Found::None => return Ok(()),
            Found::Unreadable => return Err(refused()),
            Found::Record(record) => record,
        };
        let dir = match &self.at {
            At::Share(root) => open_dir(&**root, STORE_NAME, false)?.ok_or_else(refused)?,
            At::Dir(dir) => dir.try_clone()?,
        };
        let st = rustix::fs::fstat(&dir)?;
        let key = (st.st_dev, st.st_ino);
        if st.st_uid != euid() || st.st_mode & 0o022 != 0 || *lock(&self.key) != Some(key) {
            return Err(refused());
        }
        let _shared = Shared::take(sweep_lock(key));
        let matches = |dir: &Dir, name: &str, expected: &[u8]| -> io::Result<bool> {
            let file = open_file(dir, name, OFlags::RDONLY)?;
            use std::io::Read as _;
            let mut data = Vec::with_capacity(expected.len() + 1);
            file.take((expected.len() + 1) as u64)
                .read_to_end(&mut data)?;
            Ok(data == expected)
        };
        let entry = open_entry(&dir, &record.dir_name())?.ok_or_else(refused)?;
        if !matches(&dir, STORE_ID_FILE, &record.store)?
            || !matches(&entry, OWNER_FILE, &record.encode())?
        {
            return Err(refused());
        }
        let names = names(&entry, limit)?;
        if names.len() == limit || names.iter().any(|name| name.matches(stream)) {
            return Err(refused());
        }
        Ok(())
    }

    /// The store directory, made with `create` and held. `None` if it is
    /// missing.
    pub(super) fn hold(&self, create: bool) -> io::Result<Option<Held>> {
        let Some(PrivateDir { dir, key }) = self.dir(create)? else {
            return Ok(None);
        };
        let shared = Shared::take(sweep_lock(key));
        let id = store_id(&dir)?;
        Ok(Some(Held {
            store: StoreDir { dir, id },
            _shared: shared,
        }))
    }
}

impl StoreDir {
    /// What the record of the file `fd` is open on means here.
    fn standing(&self, fd: &File) -> io::Result<Standing> {
        let record = match read_record(fd)? {
            Found::None => return Ok(Standing::None),
            Found::Unreadable => return Ok(Standing::Foreign),
            Found::Record(record) if record.store != self.id => return Ok(Standing::Foreign),
            Found::Record(record) => record,
        };
        let dir = match open_entry(&self.dir, &record.dir_name()) {
            Ok(Some(dir)) => dir,
            Ok(None) => return Ok(Standing::Lost(record)),
            Err(e) if not_ours(&e) => return Ok(Standing::Refused),
            Err(e) => return Err(e),
        };
        let mut owner = match open_file(&dir, OWNER_FILE, OFlags::RDONLY) {
            Ok(owner) => owner,
            Err(e) if not_ours(&e) => return Ok(Standing::Refused),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Standing::Foreign),
            Err(e) => return Err(e),
        };
        let mut stored = Vec::new();
        io::Read::read_to_end(&mut owner, &mut stored)?;
        if stored != record.encode() {
            return Ok(Standing::Foreign);
        }
        if let Err(e) = remove_if_there(&dir, UNREFERENCED) {
            debug!(error = %e, "store entry in use left marked unreferenced");
        }
        Ok(Standing::Entry {
            dir,
            record,
            identity: identity_of(fd)?,
        })
    }

    /// The spilled streams of the file `fd` is open on, at most `max`,
    /// where its record points, also when the file is a copy that has no
    /// entry of its own yet.
    pub(super) fn find(&self, fd: &File, max: usize) -> io::Result<Lookup> {
        match self.standing(fd)? {
            Standing::Entry { dir, .. } => {
                let names = names(&dir, max)?;
                Ok(Lookup::Entry(Spilled { dir, names }))
            }
            Standing::Refused => Ok(Lookup::Refused),
            _ => Ok(Lookup::None),
        }
    }

    /// Makes an entry for the file `fd` is open on, with the identity
    /// `of`, and returns it with its record, which the file does not carry
    /// yet.
    fn make_entry(&self, of: Identity) -> io::Result<(Record, Dir)> {
        loop {
            let record = Record {
                id: new_id()?,
                store: self.id,
                of: of.clone(),
            };
            let name = record.dir_name();
            match rustix::fs::mkdirat(&self.dir, &name, Mode::RWXU) {
                Ok(()) => {}
                Err(Errno::EXIST) => continue,
                Err(e) => return Err(e.into()),
            }
            let made = (|| {
                let dir = open_entry(&self.dir, &name)?.ok_or(io::ErrorKind::NotFound)?;
                let owner = open_file(
                    &dir,
                    OWNER_FILE,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                );
                let owner = owner?;
                owner.write_all_at(&record.encode(), 0)?;
                owner.sync_all()?;
                rustix::fs::fsync(&dir)?;
                rustix::fs::fsync(&self.dir)?;
                Ok(dir)
            })();
            return match made {
                Ok(dir) => Ok((record, dir)),
                Err(e) => {
                    let _ = self.dir.remove_dir_all(&name);
                    Err(e)
                }
            };
        }
    }

    /// Gives the file `fd` is open on an entry of its own when it reads
    /// another file's: a new id, with a copy of the streams there. Called
    /// before a write or by a sweep that saw the same record on its owner.
    fn claim(
        &self,
        fd: &File,
        expected: Option<(&Record, &Identity)>,
    ) -> io::Result<Option<[u8; 16]>> {
        let Standing::Entry {
            dir: source,
            record,
            identity,
        } = self.standing(fd)?
        else {
            return Ok(None);
        };
        if identity == record.of || expected.is_some_and(|pair| pair != (&record, &identity)) {
            return Ok(Some(record.id));
        }
        let (mine, dir) = self.make_entry(identity)?;
        let copied = (|| {
            let spilled = Spilled::unlisted(dir);
            for stream in names(&source, usize::MAX)? {
                let from = open_file(&source, &file_name(&stream)?, OFlags::RDONLY)?;
                spilled.put(&stream, |to| fill(to, &from, None).map(drop))?;
            }
            if !matches!(read_record(fd)?, Found::Record(current) if current == record) {
                return Err(Errno::AGAIN.into());
            }
            write_record(fd, &mine, XattrFlags::REPLACE)?;
            Ok(Some(mine.id))
        })();
        if copied.is_err()
            && let Err(e) = self.dir.remove_dir_all(mine.dir_name())
        {
            warn!(error = %e, "could not remove incomplete stream entry");
        }
        copied
    }

    /// The spilled streams of the file `fd` is open on, in an entry of its
    /// own: a copy claims one first.
    pub(super) fn find_own(&self, fd: &File, max: usize) -> io::Result<Lookup> {
        self.claim(fd, None)?;
        self.find(fd, max)
    }

    /// Publish the first stream before its record. A failed rename may
    /// need all the inode's attribute space to restore the destination.
    pub(super) fn put(
        &self,
        fd: &File,
        stream: &StreamName,
        write: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<(Created<'_>, File)> {
        self.claim(fd, None)?;
        let (flags, previous) = match self.standing(fd)? {
            Standing::Entry {
                dir,
                record,
                identity,
            } if identity == record.of => {
                let entry = Spilled::unlisted(dir);
                let file = entry.put(stream, write)?;
                return Ok((Created { entry, fresh: None }, file));
            }
            Standing::Entry { .. } | Standing::Foreign | Standing::Refused => {
                return Err(foreign());
            }
            Standing::None => {
                super::check_name_space(fd, 0)?;
                (XattrFlags::CREATE, None)
            }
            Standing::Lost(record) => (XattrFlags::REPLACE, Some(record)),
        };
        let (record, dir) = self.make_entry(identity_of(fd)?)?;
        let entry = Spilled::unlisted(dir);
        let result = entry.put(stream, write).and_then(|file| {
            write_record(fd, &record, flags).map_err(|e| {
                match e.raw_os_error().map(Errno::from_raw_os_error) {
                    Some(Errno::EXIST | Errno::NODATA) => foreign(),
                    _ => e,
                }
            })?;
            Ok(file)
        });
        if result.is_err()
            && let Err(e) = self.dir.remove_dir_all(record.dir_name())
        {
            warn!(error = %e, "could not remove incomplete stream entry");
        }
        let file = result?;
        let fresh = Some(NewEntry {
            store: &self.dir,
            record,
            previous,
        });
        Ok((Created { entry, fresh }, file))
    }
}

impl Store {
    /// Detaches copies whose owners are present, then removes the store
    /// entries that no record names for two sweeps in a row
    /// with no use in between. Returns the number of entries removed.
    ///
    /// Sweeps of one store run in sequence. Stream requests can run during
    /// the walk and wait while the sweep copies or removes entries. An
    /// unreadable record stops the walk before cleanup starts.
    pub(in crate::fs) fn sweep(&self, root: &Dir) -> io::Result<usize> {
        let Some(store) = self.dir(false)? else {
            return Ok(0);
        };
        let locks = sweep_lock(store.key);
        #[cfg(test)]
        if locks.sweep.try_lock().is_err() {
            pause_sweep();
        }
        let _sweep = lock(&locks.sweep);
        let mut refs = referenced(root, store.key)?;
        #[cfg(test)]
        pause_sweep();
        let _all = Exclusive::take(Arc::clone(&locks));
        if let Err(e) = refs.detach(root, &store.dir) {
            warn!(error = %e, "could not open stream store to detach copies");
        }
        let mut removed = 0;
        for entry in store.dir.entries()? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(id) = unhex(name).filter(|id| id.len() == 16) else {
                continue;
            };
            let Some(dir) = open_entry(&store.dir, name)? else {
                continue;
            };
            if refs.used.contains(id.as_slice()) {
                remove_if_there(&dir, UNREFERENCED)?;
                drop_leftovers(&dir)?;
            } else if exists(&dir, UNREFERENCED) {
                store.dir.remove_dir_all(name)?;
                removed += 1;
            } else {
                drop(open_file(
                    &dir,
                    UNREFERENCED,
                    OFlags::WRONLY | OFlags::CREATE,
                )?);
            }
        }
        Ok(removed)
    }
}

#[derive(Default)]
struct References {
    used: HashSet<[u8; 16]>,
    owners: HashSet<Record>,
    // Hard links get one attempt per sweep, even when the first attempt fails.
    copies: HashMap<(Record, Identity), Vec<OsString>>,
}

impl References {
    fn note(
        &mut self,
        fd: &impl AsFd,
        path: &[OsString],
        name: Option<OsString>,
    ) -> io::Result<()> {
        let mut buf = [0u8; 256];
        let mut large;
        let value = match rustix::fs::fgetxattr(fd, RECORD_ATTR, &mut buf[..]) {
            Ok(len) => &buf[..len],
            Err(Errno::NODATA | Errno::NOTSUP) => return Ok(()),
            Err(Errno::RANGE) => {
                large = vec![0u8; super::MAX_VALUE];
                let len = rustix::fs::fgetxattr(fd, RECORD_ATTR, &mut large[..])?;
                &large[..len]
            }
            Err(e) => return Err(e.into()),
        };
        // Even a record of an unknown version keeps its entry alive.
        if let Some(id) = value.first_chunk::<16>() {
            self.used.insert(*id);
        }
        let Some(record) = Record::decode(value) else {
            return Ok(());
        };
        match identity_of(fd) {
            Ok(of) if of == record.of => {
                self.owners.insert(record);
            }
            Ok(of) => {
                self.copies.entry((record, of)).or_insert_with(|| {
                    let mut path = path.to_vec();
                    path.extend(name);
                    path
                });
            }
            Err(e) => warn!(error = %e, "could not identify file with stored streams"),
        }
        Ok(())
    }

    /// Runs under the exclusive store lock. A request may have claimed
    /// the copy between the walk and the lock.
    fn detach(&mut self, root: &Dir, dir: &Dir) -> io::Result<()> {
        self.copies
            .retain(|(record, _), _| self.owners.contains(record));
        if self.copies.is_empty() {
            return Ok(());
        }
        let store = StoreDir {
            dir: dir.try_clone()?,
            id: store_id(dir)?,
        };
        for ((record, of), path) in &self.copies {
            match reopen(root, path).and_then(|fd| store.claim(&fd, Some((record, of)))) {
                Ok(Some(id)) => {
                    self.used.insert(id);
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(error = %e, entry = %record.dir_name(), "could not detach copied streams")
                }
            }
        }
        Ok(())
    }
}

/// Opens each component without following symlinks, including the last
/// one, which can be a file or a directory.
fn reopen(root: &Dir, path: &[OsString]) -> io::Result<File> {
    let Some((name, parent)) = path.split_last() else {
        return super::super::local::dir_as_file(root);
    };
    let dir = open_path(root, parent)?.ok_or(io::ErrorKind::NotFound)?;
    open_copy(&dir, name)?.ok_or(io::ErrorKind::NotFound.into())
}

#[cfg(test)]
pub(super) static PROC_FD_DIR: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// Only a failed name lookup can mean the entry vanished during the walk.
/// After openat succeeds, even ENOENT can mean procfs is unavailable.
fn open_copy(dir: &Dir, name: &OsStr) -> io::Result<Option<File>> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::LOOP) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let kind = rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode);
    if !kind.is_file() && !kind.is_dir() {
        return Err(super::super::local::special_file());
    }
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    #[cfg(test)]
    let path = lock(&PROC_FD_DIR)
        .as_ref()
        .map_or_else(|| path.into(), |dir| dir.join(fd.as_raw_fd().to_string()));
    let file = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(Some(file.into()))
}

/// Walk by path to keep the descriptor count independent of tree size.
fn referenced(root: &Dir, store_key: (u64, u64)) -> io::Result<References> {
    let mut refs = References::default();
    refs.note(&super::super::local::dir_as_file(root)?, &[], None)?;
    let mut pending: Vec<Vec<OsString>> = vec![Vec::new()];
    while let Some(path) = pending.pop() {
        let Some(dir) = open_path(root, &path)? else {
            continue;
        };
        if dir_key(&dir)? == store_key {
            continue;
        }
        if !path.is_empty() {
            refs.note(&dir, &path, None)?;
        }
        for entry in dir.entries()? {
            let entry = entry?;
            let file_type = match entry.file_type() {
                Ok(t) => t,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let name = entry.file_name();
            if file_type.is_dir() {
                let mut sub = path.clone();
                sub.push(name);
                pending.push(sub);
            } else if file_type.is_file()
                && let Some(fd) = open_copy(&dir, &name)?
            {
                refs.note(&fd, &path, Some(name))?;
            }
        }
    }
    Ok(refs)
}

/// Opens the directory `path` below `root` one name at a time without
/// following symlinks. `None` if it is gone or is no longer a directory.
fn open_path(root: &Dir, path: &[OsString]) -> io::Result<Option<Dir>> {
    let mut dir = root.try_clone()?;
    for name in path {
        dir = match open_dir(&dir, name, false) {
            Ok(Some(next)) => next,
            Ok(None) => return Ok(None),
            Err(e)
                if matches!(
                    e.raw_os_error().map(Errno::from_raw_os_error),
                    Some(Errno::LOOP | Errno::NOTDIR)
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
    }
    Ok(Some(dir))
}

/// Removes the files in a store entry that writes and renames left there.
fn drop_leftovers(dir: &Dir) -> io::Result<()> {
    for entry in dir.entries()? {
        let name = entry?.file_name();
        if name.to_str().is_some_and(|n| n.starts_with(ASIDE)) {
            rustix::fs::unlinkat(dir, &*name, AtFlags::empty())?;
        }
    }
    Ok(())
}

impl Spilled {
    fn unlisted(dir: Dir) -> Self {
        Self {
            dir,
            names: Vec::new(),
        }
    }

    /// Opens the file of the stream `stream` for reading, and for writing
    /// too with `write`.
    pub(in crate::fs) fn open(&self, stream: &StreamName, write: bool) -> io::Result<File> {
        let flags = if write { OFlags::RDWR } else { OFlags::RDONLY };
        open_file(&self.dir, &file_name(stream)?, flags)
    }

    /// Removes the stream `stream`.
    pub(in crate::fs) fn remove(&self, stream: &StreamName) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(
            &self.dir,
            file_name(stream)?,
            AtFlags::empty(),
        )?)
    }

    /// Moves the name only. The caller syncs the directory separately
    /// so it knows whether a failed rename needs to be undone.
    pub(in crate::fs) fn rename(&self, from: &StreamName, to: &StreamName) -> io::Result<()> {
        let from = file_name(from)?;
        rustix::fs::renameat(&self.dir, &from, &self.dir, file_name(to)?)?;
        #[cfg(test)]
        if BLOCK_RENAME_BACK.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.dir.create_dir(from).unwrap();
        }
        Ok(())
    }

    pub(super) fn sync_dir(&self) -> io::Result<()> {
        #[cfg(test)]
        crate::tests::faulty::check_fsync(&FAIL_RENAME_SYNC)?;
        Ok(rustix::fs::fsync(&self.dir)?)
    }

    /// Sets the stream `stream` aside under another name, from where
    /// [`Spilled::restore`] puts it back.
    pub(in crate::fs) fn set_aside(&self, stream: &StreamName) -> io::Result<()> {
        let name = file_name(stream)?;
        Ok(rustix::fs::renameat(
            &self.dir,
            &name,
            &self.dir,
            format!("{ASIDE}{name}"),
        )?)
    }

    pub(in crate::fs) fn restore(&self, stream: &StreamName) -> io::Result<()> {
        let name = file_name(stream)?;
        Ok(rustix::fs::renameat(
            &self.dir,
            format!("{ASIDE}{name}"),
            &self.dir,
            &name,
        )?)
    }

    /// Removes the stream `stream` that was set aside.
    pub(in crate::fs) fn drop_aside(&self, stream: &StreamName) -> io::Result<()> {
        let name = format!("{ASIDE}{}", file_name(stream)?);
        Ok(rustix::fs::unlinkat(&self.dir, name, AtFlags::empty())?)
    }

    /// Publishes a new stream after syncing its contents. The destination
    /// name must be absent, since a failed sync removes the published file.
    pub(in crate::fs) fn put(
        &self,
        stream: &StreamName,
        write: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<File> {
        let name = file_name(stream)?;
        let temp = format!("{ASIDE}{ASIDE}{name}");
        remove_if_there(&self.dir, &temp)?;
        let mut published = false;
        let written = (|| {
            let file = open_file(
                &self.dir,
                &temp,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            )?;
            write(&file)?;
            file.sync_all()?;
            rustix::fs::renameat(&self.dir, &temp, &self.dir, &name)?;
            published = true;
            self.sync_dir()?;
            Ok(file)
        })();
        if written.is_err() {
            if published {
                let _ = rustix::fs::unlinkat(&self.dir, &name, AtFlags::empty());
                let _ = self.sync_dir();
            } else {
                let _ = rustix::fs::unlinkat(&self.dir, &temp, AtFlags::empty());
            }
        }
        written
    }
}

/// Logs once that the store of a share is not used.
pub(in crate::fs) fn warn_unusable(e: &io::Error) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| warn!(error = %e, "stream store not used"));
}

#[cfg(test)]
#[test]
fn sweep_reopen_refuses_a_fifo_in_place_of_a_copy() {
    let td = tempfile::tempdir().unwrap();
    let root = Dir::from_std_file(File::open(td.path()).unwrap());
    crate::fs::local::tests::mkfifo(&td.path().join("copy"));
    assert!(reopen(&root, &["copy".into()]).is_err());
}
