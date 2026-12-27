use std::io::{Read as _, Write as _};
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::windows::io::AsRawHandle as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::backend::{FILE_ATTRIBUTE_HIDDEN, OpenIntent, RENAME_WAIT, ShareBackend};
use crate::error::SmbError;
use crate::fs::LocalFsBackend;
use crate::fs::local::io_to_smb;
use crate::tests::gated::{Gated, Op};
use crate::tests::streams::{Client, Create, server_on};
use crate::tests::util::{dir_opts, on_admin_share, opts, path, scratch_dir};

/// How a test reaches the directory it works in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::fs) enum Root {
    /// The directory's own path.
    Local,
    /// The directory on the administrative share of its drive on this
    /// host, through the SMB redirector.
    Unc,
}

/// `path` as `root` reaches it.
pub(in crate::fs) fn reach(path: &Path, root: Root) -> PathBuf {
    match root {
        Root::Local => path.to_path_buf(),
        Root::Unc => on_admin_share(path),
    }
}

/// A thread that opens each of a list of paths in turn for its
/// attributes, sharing all access, and closes it at once, as a virus
/// scanner opens new names, until it is stopped.
pub(in crate::fs) struct Opener {
    stop: Arc<AtomicBool>,
    opens: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Opener {
    /// Starts opening `paths`, and returns once 3 opens were tried.
    pub(in crate::fs) fn start(paths: Vec<PathBuf>) -> Self {
        assert!(!paths.is_empty(), "an opener needs a path");
        let stop = Arc::new(AtomicBool::new(false));
        let opens = Arc::new(AtomicUsize::new(0));
        let thread = {
            let (stop, opens) = (Arc::clone(&stop), Arc::clone(&opens));
            std::thread::spawn(move || {
                for path in paths.iter().cycle() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let _ = std::fs::OpenOptions::new()
                        .access_mode(FILE_READ_ATTRIBUTES)
                        .share_mode(SHARE_ALL)
                        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                        .open(path);
                    opens.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        while opens.load(Ordering::Relaxed) < 3 {
            std::thread::yield_now();
        }
        Self {
            stop,
            opens,
            thread: Some(thread),
        }
    }

    /// Stops the thread, and asserts it tried at least 3 opens.
    pub(in crate::fs) fn stop(mut self) {
        self.join();
        let opens = self.opens.load(Ordering::Relaxed);
        assert!(opens >= 3, "the opener tried {opens} opens");
    }

    fn join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

impl Drop for Opener {
    fn drop(&mut self) {
        self.join();
    }
}

/// Runs `body` on each root, one after the other, and names the root a
/// failure happened on.
pub(in crate::fs) fn on_each_root(body: fn(Root)) {
    for root in [Root::Local, Root::Unc] {
        if let Err(e) = std::thread::spawn(move || body(root)).join() {
            let message = e
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| e.downcast_ref::<&str>().copied())
                .unwrap_or("");
            panic!("failed on the {root:?} root: {message}");
        }
    }
}

/// Runs the test `body` on each root, one after the other, and names the
/// root a failure happened on.
pub(in crate::fs) async fn on_each_root_async<F>(body: fn(Root) -> F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    for root in [Root::Local, Root::Unc] {
        if let Err(e) = tokio::spawn(body(root)).await {
            panic!("failed on the {root:?} root: {e}");
        }
    }
}

fn open_dir(path: &Path) -> Dir {
    Dir::open_ambient_dir(path, ambient_authority()).unwrap()
}

/// The names `dir` lists, sorted.
fn names(dir: &Dir) -> Vec<String> {
    let mut names: Vec<String> = dir
        .entries()
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The names in the directory `path` of the host, sorted.
pub(in crate::fs) fn host_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Makes the file `path` below `dir` with `data`.
fn create(dir: &Dir, path: &str, data: &[u8]) {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    let file = dir.open_with(path, &options).unwrap();
    (&*file).write_all(data).unwrap();
}

/// The data of the file `path` below `dir`.
fn read(dir: &Dir, path: &str) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    let file = dir.open_with(path, &options)?;
    let mut data = Vec::new();
    (&*file).read_to_end(&mut data)?;
    Ok(data)
}

/// Deletes what `path` names below `dir`, a link there itself, in place:
/// at once where the volume deletes with POSIX semantics, else when its
/// last handle closes.
fn remove(dir: &Dir, path: &str, is_dir: bool) -> io::Result<()> {
    let removal = dir.open_removal(path, is_dir)?;
    match removal.delete_posix() {
        Err(status) if refuses_posix(status) => removal.delete_on_close(),
        deleted => deleted,
    }
    .map_err(nt_error)
}

/// Makes the junction `link` to the directory `target`.
pub(in crate::fs) fn junction(link: &Path, target: &Path) {
    let made = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

/// Makes the file symlink `link` to `target`. Panics where this process
/// may not make symlinks.
fn symlink(link: &Path, target: impl AsRef<Path>) {
    if let Err(e) = std::os::windows::fs::symlink_file(target, link) {
        panic!("the tests need the right to make symlinks: {e}");
    }
}

/// Makes the directory symlink `link` to `target`. Panics where this
/// process may not make symlinks.
pub(in crate::fs) fn symlink_dir(link: &Path, target: impl AsRef<Path>) {
    if let Err(e) = std::os::windows::fs::symlink_dir(target, link) {
        panic!("the tests need the right to make symlinks: {e}");
    }
}

fn is_escape(result: io::Result<impl Sized>) -> bool {
    result.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

fn is_not_found(result: io::Result<impl Sized>) -> bool {
    result.is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

#[test]
fn files_and_directories_are_made_opened_and_listed() {
    on_each_root(|root| {
        let td = scratch_dir();
        let dir = open_dir(&reach(td.path(), root));
        create(&dir, "a.txt", b"one");
        dir.create_dir("d").unwrap();
        create(&dir, "d\\b.txt", b"two");
        assert_eq!(names(&dir), ["a.txt", "d"]);
        assert_eq!(read(&dir, "d\\b.txt").unwrap(), b"two");
        assert_eq!(read(&dir, "d\\..\\a.txt").unwrap(), b"one");

        let file = dir.metadata("a.txt").unwrap();
        assert!(!file.is_dir());
        assert_eq!(file.len(), 3);
        assert!(file.file_index().is_some());
        assert!(dir.metadata("d").unwrap().is_dir());
        assert!(dir.metadata(".").unwrap().is_dir());

        let listed: Vec<_> = dir.entries().unwrap().map(Result::unwrap).collect();
        let entry = |name: &str| listed.iter().find(|e| e.file_name() == name).unwrap();
        assert_eq!(entry("a.txt").metadata().unwrap().len(), 3);
        assert!(entry("d").file_type().unwrap().is_dir());
        assert!(!entry("a.txt").file_type().unwrap().is_symlink());

        let exists = |e: io::Error| e.kind() == io::ErrorKind::AlreadyExists;
        assert!(dir.create_dir("d").is_err_and(exists));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        assert!(dir.open_with("a.txt", &options).is_err_and(exists));
        let missing = read(&dir, "missing.txt").unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    });
}

#[test]
fn renames_move_and_replace() {
    on_each_root(|root| {
        let td = scratch_dir();
        let dir = open_dir(&reach(td.path(), root));
        create(&dir, "a.txt", b"one");
        create(&dir, "b.txt", b"two");
        dir.create_dir("d").unwrap();

        dir.rename("a.txt", &dir, "c.txt").unwrap();
        assert_eq!(names(&dir), ["b.txt", "c.txt", "d"]);
        dir.rename("c.txt", &dir, "d\\c.txt").unwrap();
        assert_eq!(names(&dir), ["b.txt", "d"]);
        let sub = open_dir(&reach(&td.path().join("d"), root));
        assert_eq!(names(&sub), ["c.txt"]);

        sub.rename("c.txt", &dir, "b.txt").unwrap();
        assert_eq!(read(&dir, "b.txt").unwrap(), b"one");
        assert!(names(&sub).is_empty());

        // A target open elsewhere is replaced where the volume renames with
        // POSIX semantics, and the rename is refused elsewhere.
        let held = std::fs::File::open(td.path().join("b.txt")).unwrap();
        create(&dir, "e.txt", b"three");
        let replaced = dir.rename("e.txt", &dir, "b.txt");
        match root {
            Root::Local => {
                replaced.unwrap();
                assert_eq!(read(&dir, "b.txt").unwrap(), b"three");
                assert_eq!(names(&dir), ["b.txt", "d"]);
            }
            Root::Unc => {
                assert_eq!(
                    replaced.unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
                assert_eq!(read(&dir, "b.txt").unwrap(), b"one");
                assert_eq!(names(&dir), ["b.txt", "d", "e.txt"]);
                remove(&dir, "e.txt", false).unwrap();
            }
        }
        drop(held);

        // `open_ambient_dir` does not share delete access.
        drop(sub);
        dir.rename("d", &dir, "renamed").unwrap();
        assert_eq!(names(&dir), ["b.txt", "renamed"]);
        let missing = dir.rename("missing", &dir, "x").unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    });
}

#[test]
fn deletes_remove_files_and_empty_directories() {
    on_each_root(|root| {
        let td = scratch_dir();
        let dir = open_dir(&reach(td.path(), root));
        create(&dir, "f.txt", b"x");
        dir.create_dir("empty").unwrap();
        dir.create_dir("full").unwrap();
        create(&dir, "full\\inside.txt", b"x");

        remove(&dir, "f.txt", false).unwrap();
        remove(&dir, "empty", true).unwrap();
        let full = remove(&dir, "full", true).unwrap_err();
        assert_eq!(full.kind(), io::ErrorKind::DirectoryNotEmpty);
        assert_eq!(names(&dir), ["full"]);
        let missing = remove(&dir, "f.txt", false).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);

        // The name goes at once while the file is open elsewhere where the
        // volume deletes with POSIX semantics, and with the last handle
        // elsewhere.
        create(&dir, "held.txt", b"x");
        let held = std::fs::File::open(td.path().join("held.txt")).unwrap();
        remove(&dir, "held.txt", false).unwrap();
        match root {
            Root::Local => assert_eq!(names(&dir), ["full"]),
            Root::Unc => assert_eq!(names(&dir), ["full", "held.txt"]),
        }
        drop(held);
        assert_eq!(names(&dir), ["full"]);

        create(&dir, "read-only.txt", b"x");
        let path = td.path().join("read-only.txt");
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        remove(&dir, "read-only.txt", false).unwrap();
        assert_eq!(names(&dir), ["full"]);

        remove(&dir, "full\\inside.txt", false).unwrap();
        remove(&dir, "full", true).unwrap();
        assert!(names(&dir).is_empty());
    });
}

#[test]
fn paths_stay_below_the_directory() {
    on_each_root(|root| {
        let td = scratch_dir();
        let dir = open_dir(&reach(td.path(), root));
        create(&dir, "a.txt", b"one");
        dir.create_dir("sub").unwrap();
        for path in [
            "..",
            "..\\a.txt",
            "sub\\..\\..\\a.txt",
            "C:\\a.txt",
            "C:a.txt",
            "\\a.txt",
            "\\\\?\\C:\\a.txt",
        ] {
            assert!(is_escape(read(&dir, path)), "{path}");
            assert!(is_escape(dir.metadata(path)), "{path}");
            assert!(
                is_escape(dir.create_dir(Path::new(path).join("x"))),
                "{path}"
            );
        }
        let sub = open_dir(&reach(&td.path().join("sub"), root));
        assert!(is_escape(read(&sub, "..\\a.txt")));

        // A file in the middle of a path.
        let through = read(&dir, "a.txt\\x").unwrap_err();
        assert_eq!(through.raw_os_error(), Some(ERROR_DIRECTORY));
        let through = dir.create_dir("a.txt\\x").unwrap_err();
        assert_eq!(through.raw_os_error(), Some(ERROR_DIRECTORY));
    });
}

#[test]
fn junctions_are_not_followed() {
    on_each_root(|root| {
        let outside = scratch_dir();
        create(&open_dir(outside.path()), "secret.txt", b"secret");
        let td = scratch_dir();
        let dir = open_dir(&reach(td.path(), root));
        dir.create_dir("sub").unwrap();
        create(&dir, "sub\\in.txt", b"in");
        junction(&td.path().join("out"), outside.path());
        junction(&td.path().join("in"), &td.path().join("sub"));

        for link in ["out", "in"] {
            assert!(is_escape(dir.metadata(link)), "{link}");
            assert!(
                is_escape(read(&dir, &format!("{link}\\secret.txt"))),
                "{link}"
            );
            assert!(is_escape(read(&dir, &format!("{link}\\in.txt"))), "{link}");
            assert!(is_escape(dir.create_dir(format!("{link}\\x"))), "{link}");
            let itself = dir.symlink_metadata(link).unwrap();
            assert!(itself.file_type().is_symlink(), "{link}");
            assert!(!itself.is_dir(), "{link}");
        }
        let listed: Vec<_> = dir.entries().unwrap().map(Result::unwrap).collect();
        let out = listed.iter().find(|e| e.file_name() == "out").unwrap();
        assert!(out.file_type().unwrap().is_symlink());
        assert_eq!(out.ea_size(), None);

        remove(&dir, "out", true).unwrap();
        assert_eq!(names(&dir), ["in", "sub"]);
        assert_eq!(
            names(&open_dir(outside.path())),
            ["secret.txt"],
            "the target stays"
        );
    });
}

#[test]
fn symlinks_are_followed_only_to_relative_targets_inside() {
    on_each_root(|root| {
        let outside = scratch_dir();
        create(&open_dir(outside.path()), "secret.txt", b"secret");
        let outside_name = outside.path().file_name().unwrap().to_str().unwrap();
        let td = scratch_dir();
        let dir = open_dir(&reach(td.path(), root));
        create(&dir, "a.txt", b"one");
        dir.create_dir("sub").unwrap();
        symlink(&td.path().join("rel"), "a.txt");
        symlink(&td.path().join("sub").join("up"), "..\\a.txt");
        symlink(&td.path().join("sub").join("deep"), "..\\sub\\up");
        let escaping = format!("..\\{outside_name}\\secret.txt");
        symlink(&td.path().join("esc"), &escaping);
        symlink(
            &td.path().join("sub").join("esc"),
            format!("..\\{escaping}"),
        );
        symlink(&td.path().join("abs"), outside.path().join("secret.txt"));
        symlink(&td.path().join("loop"), "loop");
        assert!(td.path().join("esc").exists(), "the host follows it");

        assert_eq!(read(&dir, "rel").unwrap(), b"one");
        assert_eq!(read(&dir, "sub\\up").unwrap(), b"one");
        assert_eq!(read(&dir, "sub\\deep").unwrap(), b"one");
        assert_eq!(dir.metadata("rel").unwrap().len(), 3);
        assert!(
            dir.symlink_metadata("rel")
                .unwrap()
                .file_type()
                .is_symlink()
        );
        for link in ["esc", "sub\\esc", "abs"] {
            assert!(is_escape(read(&dir, link)), "{link}");
            assert!(is_escape(dir.metadata(link)), "{link}");
        }
        let looped = read(&dir, "loop").unwrap_err();
        assert_eq!(looped.raw_os_error(), Some(ERROR_TOO_MANY_LINKS));

        // A chain of 40 links is followed, one of 41 is not.
        for i in 1..=40 {
            let target = if i == 40 {
                "a.txt".to_string()
            } else {
                format!("l{}", i + 1)
            };
            symlink(&td.path().join(format!("l{i}")), target);
        }
        symlink(&td.path().join("l0"), "l1");
        assert_eq!(read(&dir, "l1").unwrap(), b"one");
        let long = read(&dir, "l0").unwrap_err();
        assert_eq!(long.raw_os_error(), Some(ERROR_TOO_MANY_LINKS));

        remove(&dir, "rel", false).unwrap();
        assert_eq!(read(&dir, "a.txt").unwrap(), b"one", "the target stays");
    });
}

#[test]
fn listed_links_recover_ancestors_without_normalized_names() {
    on_each_root(|root| {
        let td = scratch_dir();
        let dir = Arc::new(open_dir(&reach(td.path(), root)));
        create(&dir, "file", b"data");
        dir.create_dir("sub").unwrap();
        symlink(&td.path().join("sub/up"), r"..\file");
        symlink(&td.path().join("sub/out"), r"..\..\file");
        let sub = dir.open_dir("sub", &shared_dir_options()).unwrap();
        let held = sub.pin_for_listing(&dir).unwrap();
        dir.volume
            .no_normalized_names
            .store(true, Ordering::Relaxed);
        assert_eq!(held.metadata("up").unwrap().len(), 4);
        assert!(is_escape(held.metadata("out")));
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ListingFault {
    InvalidClass,
    ZeroId,
}

#[derive(Default)]
pub(super) struct ListingProbe {
    pub(super) fault: Mutex<Option<ListingFault>>,
    pub(super) opens: Mutex<Vec<PathBuf>>,
}

#[tokio::test]
async fn listings_refresh_only_files_with_open_writers() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        fs::write(td.path().join("other"), b"data").unwrap();
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        let (dir, _) = backend
            .open(&path(""), dir_opts(OpenIntent::Open))
            .await
            .unwrap();
        let (reader, _) = backend.open(&path("other"), reading()).await.unwrap();
        let (first, _) = backend
            .open(&path("f"), opts(OpenIntent::Create))
            .await
            .unwrap();
        let (second, _) = backend
            .open(&path("f"), opts(OpenIntent::Open))
            .await
            .unwrap();
        let probe = backend.root_volume().listing.get_or_init(Default::default);
        drop(first);
        second.write(70_000, b"x").await.unwrap();
        let entries = dir.list_dir(None).await.unwrap();
        let file = entries.iter().find(|entry| entry.info.name == "f").unwrap();
        assert_eq!(file.info.end_of_file, 70_001);
        assert_eq!(
            std::mem::take(&mut *probe.opens.lock().unwrap()),
            [PathBuf::from("f")]
        );

        second.close().await.unwrap();
        assert_eq!(dir.list_dir(None).await.unwrap().len(), 2);
        assert!(probe.opens.lock().unwrap().is_empty());
        reader.close().await.unwrap();
        dir.close().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn file_id_dir_listing_skips_per_entry_opens() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        fs::write(td.path().join("Data.txt"), b"contents").unwrap();
        fs::write(td.path().join("empty"), b"").unwrap();
        fs::create_dir(td.path().join("sub")).unwrap();
        fs::create_dir(td.path().join("other")).unwrap();
        symlink(&td.path().join("link"), "Data.txt");

        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        let (file, _) = backend
            .open(&path("Data.txt"), opts(OpenIntent::Open))
            .await
            .unwrap();
        file.set_eas(&[crate::Ea::new("TAG", b"value".to_vec())])
            .await
            .unwrap();
        file.close().await.unwrap();
        let (dir, _) = backend
            .open(&path(""), dir_opts(OpenIntent::Open))
            .await
            .unwrap();
        let probe = backend.root_volume().listing.get_or_init(Default::default);
        for fault in [
            None,
            Some(ListingFault::InvalidClass),
            Some(ListingFault::ZeroId),
        ] {
            *probe.fault.lock().unwrap() = fault;
            let mut entries = dir.list_dir(None).await.unwrap();
            let mut opens = std::mem::take(&mut *probe.opens.lock().unwrap());
            opens.sort();
            entries.sort_by(|a, b| a.info.name.cmp(&b.info.name));
            let names = ["Data.txt", "empty", "link", "other", "sub"];
            let expected = if fault.is_some() {
                names.map(PathBuf::from).to_vec()
            } else {
                vec![PathBuf::from("link")]
            };
            assert_eq!(opens, expected, "{root:?} {fault:?}");
            assert_eq!(entries.len(), names.len());
            for (entry, name) in entries.iter().zip(names) {
                let info = &entry.info;
                assert_eq!(info.name, name);
                let options = match name {
                    "other" | "sub" => dir_opts(OpenIntent::Open),
                    _ => reading(),
                };
                let (handle, _) = backend.open(&path(name), options).await.unwrap();
                let stat = handle.stat().await.unwrap();
                handle.close().await.unwrap();
                assert_ne!(info.file_index, 0, "{name}");
                assert_eq!(info.file_index, stat.file_index, "{name}");
                assert_eq!(info.end_of_file, stat.end_of_file, "{name}");
                assert_eq!(info.allocation_size, stat.allocation_size, "{name}");
                assert_eq!(info.file_attributes, stat.file_attributes, "{name}");
                assert_eq!(info.is_directory, stat.is_directory, "{name}");
                assert_eq!(info.read_only, stat.read_only, "{name}");
                assert_eq!(info.ea_size, stat.ea_size, "{name}");
                assert_eq!(info.ea_size > 0, matches!(name, "Data.txt" | "link"));
                assert_eq!(info.creation_time, stat.creation_time, "{name}");
                assert_eq!(info.last_access_time, stat.last_access_time, "{name}");
                assert_eq!(info.last_write_time, stat.last_write_time, "{name}");
                assert_eq!(info.change_time, stat.change_time, "{name}");
            }
        }
        dir.close().await.unwrap();
    })
    .await;
}

#[test]
fn zero_file_ids_keep_the_listing_position_across_batches() {
    on_each_root(|root| {
        let td = scratch_dir();
        let expected: Vec<_> = (0..160)
            .map(|i| format!("{i:03}{}", "x".repeat(200)))
            .collect();
        for name in &expected {
            fs::write(td.path().join(name), b"").unwrap();
        }
        let dir = open_dir(&reach(td.path(), root));
        let mut entries = dir.entries().unwrap();
        entries.fault = Some(ListingFault::ZeroId);
        let mut actual: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        actual.sort();
        assert_eq!(actual, expected);
    });
}

#[test]
fn listings_of_one_open_directory_each_have_their_own_position() {
    on_each_root(|root| {
        let td = scratch_dir();
        // Long names, so a listing takes several calls.
        let count = 400;
        for i in 0..count {
            let name = format!("{i:04}{}", "x".repeat(200));
            std::fs::write(td.path().join(name), b"").unwrap();
        }
        let dir = open_dir(&reach(td.path(), root));
        let mut first = dir.entries().unwrap();
        first.next().unwrap().unwrap();
        let second = dir.entries().unwrap().count();
        let rest = first.count();
        assert_eq!(second, count);
        assert_eq!(rest + 1, count);

        let mut a = dir.entries().unwrap();
        let mut b = dir.entries().unwrap();
        let (mut from_a, mut from_b) = (0, 0);
        loop {
            let (x, y) = (a.next(), b.next());
            if x.is_none() && y.is_none() {
                break;
            }
            from_a += usize::from(x.is_some());
            from_b += usize::from(y.is_some());
        }
        assert_eq!((from_a, from_b), (count, count));
    });
}

/// Options that open a directory to look names up from, sharing all
/// access, as the backend opens a directory a client opens.
fn shared_dir_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    options
}

/// A directory a lookup has opened on its way cannot be renamed until the
/// lookup ends, so the lookup cannot be led out through a junction put in
/// its place. One test runs both roots, as the hook is shared.
#[test]
fn a_directory_a_lookup_passes_through_stays_where_it_is() {
    for root in [Root::Local, Root::Unc] {
        let outside = scratch_dir();
        std::fs::create_dir(outside.path().join("b")).unwrap();
        std::fs::write(outside.path().join("b").join("f.txt"), b"outside").unwrap();
        let td = scratch_dir();
        let name = "held-by-a-lookup";
        std::fs::create_dir_all(td.path().join(name).join("b")).unwrap();
        std::fs::write(td.path().join(name).join("b").join("f.txt"), b"inside").unwrap();
        let dir = open_dir(&reach(td.path(), root));

        let renamed: Arc<Mutex<Vec<io::Result<()>>>> = Arc::default();
        {
            let renamed = Arc::clone(&renamed);
            let (at, outside) = (td.path().to_path_buf(), outside.path().to_path_buf());
            *lock_hook() = Some(Box::new(move |opened: &OsStr| {
                if opened != name {
                    return;
                }
                let moved = std::fs::rename(at.join(name), at.join("moved"));
                if moved.is_ok() {
                    junction(&at.join(name), &outside);
                }
                renamed.lock().unwrap().push(moved);
            }));
        }
        let data = read(&dir, &format!("{name}\\b\\f.txt"));
        *lock_hook() = None;

        let renamed = std::mem::take(&mut *renamed.lock().unwrap());
        assert_eq!(renamed.len(), 1, "{root:?}");
        let refused = renamed.into_iter().next().unwrap().unwrap_err();
        assert_eq!(
            refused.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION),
            "{root:?}: {refused}"
        );
        assert_eq!(data.unwrap(), b"inside", "{root:?}");
    }
}

/// A directory renamed on the host while a client holds it, with a
/// junction to a directory outside the share put under its name, leads
/// lookups from the held handle nowhere.
#[test]
fn a_held_directory_swapped_for_a_junction_leads_nowhere() {
    on_each_root(|root| {
        let outside = scratch_dir();
        std::fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
        std::fs::write(outside.path().join("secret.txt:s"), b"stream").unwrap();
        let td = scratch_dir();
        std::fs::create_dir(td.path().join("a")).unwrap();
        std::fs::write(td.path().join("a").join("inside.txt"), b"inside").unwrap();
        let dir = open_dir(&reach(td.path(), root));
        let held = dir.open_dir("a", &shared_dir_options()).unwrap();
        assert_eq!(read(&held, "inside.txt").unwrap(), b"inside");

        std::fs::rename(td.path().join("a"), td.path().join("a-old")).unwrap();
        junction(&td.path().join("a"), outside.path());

        assert!(is_not_found(held.metadata("secret.txt")));
        assert!(is_not_found(read(&held, "secret.txt")));
        let stream: crate::stream::StreamName = "s".parse().unwrap();
        let peeked = crate::fs::windows_streams::peek_entries(
            &held,
            &[("secret.txt".to_string(), vec![(stream, 16)])],
        );
        assert_eq!(peeked, [vec![None]]);
        // A local handle still reaches the directory it was opened on; a
        // handle through an SMB share reaches nothing once the directory
        // has another name.
        match root {
            Root::Local => assert_eq!(read(&held, "inside.txt").unwrap(), b"inside"),
            Root::Unc => assert!(is_not_found(read(&held, "inside.txt"))),
        }
    });
}

/// Options that open an existing file to read it.
pub(in crate::fs) fn reading() -> crate::backend::OpenOptions {
    crate::backend::OpenOptions {
        read: true,
        intent: OpenIntent::Open,
        ..crate::backend::OpenOptions::default()
    }
}

/// A file and a directory a client holds, renamed on the host with others
/// made under their old names: calls through the held handles that open
/// them again reach the held ones or fail as not found, and leave the new
/// ones alone.
#[tokio::test]
async fn calls_through_held_handles_leave_new_files_under_their_names_alone() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        std::fs::write(td.path().join("f.txt"), b"old").unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        assert!(backend.capabilities().extended_attributes);
        let (file, _) = backend.open(&path("f.txt"), reading()).await.unwrap();
        let (dir, _) = backend
            .open(&path("d"), dir_opts(OpenIntent::Open))
            .await
            .unwrap();

        std::fs::rename(td.path().join("f.txt"), td.path().join("f-old.txt")).unwrap();
        std::fs::write(td.path().join("f.txt"), b"new").unwrap();
        std::fs::rename(td.path().join("d"), td.path().join("d-old")).unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        std::fs::write(td.path().join("d").join("marker"), b"").unwrap();

        let ea = crate::Ea::new("TAG", b"x".to_vec());
        let results = [
            ("file eas", file.set_eas(std::slice::from_ref(&ea)).await),
            ("dir eas", dir.set_eas(std::slice::from_ref(&ea)).await),
            (
                "file attributes",
                file.set_attributes(FILE_ATTRIBUTE_HIDDEN).await,
            ),
            (
                "dir attributes",
                dir.set_attributes(FILE_ATTRIBUTE_HIDDEN).await,
            ),
        ];
        let listed = dir.list_dir(None).await;
        for (call, result) in &results {
            match (root, result) {
                (_, Ok(())) | (Root::Unc, Err(SmbError::NotFound)) => {}
                _ => panic!("{call}: {result:?}"),
            }
        }
        match (root, &listed) {
            (_, Ok(entries)) => assert!(entries.is_empty(), "{entries:?}"),
            (Root::Unc, Err(SmbError::NotFound)) => {}
            _ => panic!("listing: {listed:?}"),
        }

        let hidden = |name: &str| {
            std::fs::metadata(td.path().join(name))
                .unwrap()
                .file_attributes()
                & FILE_ATTRIBUTE_HIDDEN
                != 0
        };
        let fresh = LocalFsBackend::new(td.path()).unwrap();
        let eas_of = async |name: &str, opts| {
            let (handle, _) = fresh.open(&path(name), opts).await.unwrap();
            let eas = handle.eas().await.unwrap();
            handle.close().await.unwrap();
            eas
        };
        assert!(eas_of("f.txt", reading()).await.is_empty());
        assert!(eas_of("d", dir_opts(OpenIntent::Open)).await.is_empty());
        assert!(!hidden("f.txt"));
        assert!(!hidden("d"));
        assert_eq!(std::fs::read(td.path().join("f.txt")).unwrap(), b"new");

        // The held ones changed where the call went through.
        let set = |at: usize| results[at].1.is_ok();
        assert_eq!(!eas_of("f-old.txt", reading()).await.is_empty(), set(0));
        assert_eq!(
            !eas_of("d-old", dir_opts(OpenIntent::Open)).await.is_empty(),
            set(1)
        );
        assert_eq!(hidden("f-old.txt"), set(2));
        assert_eq!(hidden("d-old"), set(3));
        file.close().await.unwrap();
        dir.close().await.unwrap();
    })
    .await;
}

/// Makes `path` a reparse point of a WSL symlink to `target`, a name
/// surrogate the share does not follow.
fn lx_symlink(path: &Path, target: &str) {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;

    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .unwrap();
    // The tag, the data length, a reserved word, then the data: a version
    // of 2 and the target.
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(target.as_bytes());
    let mut buf = IO_REPARSE_TAG_LX_SYMLINK.to_le_bytes().to_vec();
    buf.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&data);
    set_reparse_point(&file, &buf);
}

fn set_reparse_point(file: &fs::File, buf: &[u8]) {
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

    let mut returned = 0u32;
    // SAFETY: the handle is open for the call, `buf` is a live buffer of
    // the length passed, `returned` is a live local, and there is no
    // output buffer and no OVERLAPPED, as the handle is synchronous.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            buf.as_ptr().cast(),
            buf.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
}

#[test]
fn reparse_tag_classification() {
    const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
    let point = |reparse_tag| FileType {
        attributes: FILE_ATTRIBUTE_REPARSE_POINT,
        reparse_tag,
    };
    assert!(point(IO_REPARSE_TAG_DEDUP).is_non_surrogate_reparse_point());
    assert!(point(0x42).is_non_surrogate_reparse_point());
    assert!(!point(IO_REPARSE_TAG_SYMLINK).is_non_surrogate_reparse_point());
    assert!(!point(IO_REPARSE_TAG_MOUNT_POINT).is_non_surrogate_reparse_point());
    let regular = FileType {
        attributes: FILE_ATTRIBUTE_NORMAL,
        reparse_tag: 0,
    };
    assert!(!regular.is_non_surrogate_reparse_point());
}

fn make_stub(root: &Path) {
    let mut file = fs::File::create_new(root.join("stub")).unwrap();
    file.write_all(b"original").unwrap();
    fs::write(root.join("stub:notes"), b"contents").unwrap();
    // REPARSE_GUID_DATA_BUFFER with an application tag and no payload.
    let mut buf = [0u8; 24];
    buf[..4].copy_from_slice(&0x42u32.to_le_bytes());
    buf[8..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    set_reparse_point(&file, &buf);
    assert_eq!(attribute_tag(&file).unwrap().reparse_tag, 0x42);
}

#[tokio::test]
async fn smb_reparse_metadata_rename_and_delete() {
    use crate::ntstatus::STATUS_IO_REPARSE_TAG_NOT_HANDLED;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_DELETE_ON_CLOSE, FILE_OVERWRITE};

    let td = scratch_dir();
    make_stub(td.path());
    let backend = LocalFsBackend::new(td.path()).unwrap();
    let state = server_on(
        crate::Share::new("home", backend)
            .public()
            .named_streams(true),
    );
    let mut client = Client::new(&state).await;
    for access in [
        FILE_READ_DATA,
        FILE_WRITE_DATA,
        FILE_APPEND_DATA,
        FILE_EXECUTE,
        GENERIC_READ,
        GENERIC_WRITE,
        GENERIC_EXECUTE,
        GENERIC_ALL,
    ] {
        assert_eq!(
            client
                .create(Create::new("stub").access(access, SHARE_ALL))
                .await
                .err(),
            Some(STATUS_IO_REPARSE_TAG_NOT_HANDLED),
            "{access:#x}"
        );
    }
    for create in [
        Create::new("stub").disposition(FILE_OVERWRITE),
        Create::new("stub:notes"),
        Create::new("stub")
            .access(DELETE, SHARE_ALL)
            .disposition(FILE_CREATE),
    ] {
        assert_eq!(
            client.create(create).await.err(),
            Some(STATUS_IO_REPARSE_TAG_NOT_HANDLED)
        );
    }
    let attributes = client
        .open(
            Create::new("stub")
                .access(FILE_READ_ATTRIBUTES, SHARE_ALL)
                .disposition(FILE_OPEN_IF),
        )
        .await;
    assert!(
        !client
            .file_info(attributes, crate::info_class::FILE_BASIC_INFORMATION)
            .await
            .is_empty()
    );
    client.close(attributes).await;
    let delete = Create::new("stub").access(DELETE, SHARE_ALL);
    let file = client.open(delete).await;
    assert_eq!(client.rename(file, "moved", false).await, 0);
    assert!(!td.path().join("stub").try_exists().unwrap());
    assert_eq!(
        fs::symlink_metadata(td.path().join("moved")).unwrap().len(),
        8
    );
    assert_eq!(
        client
            .set_info(
                file,
                crate::info_class::FILE_DISPOSITION_INFORMATION,
                vec![1]
            )
            .await,
        0
    );
    client.close(file).await;
    assert!(!td.path().join("moved").try_exists().unwrap());
    make_stub(td.path());
    let file = client.open(delete.options(FILE_DELETE_ON_CLOSE)).await;
    client.close(file).await;
    assert!(!td.path().join("stub").try_exists().unwrap());
}

#[tokio::test]
async fn a_stream_rename_leaves_reparse_data_in_place() {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

    let td = scratch_dir();
    make_stub(td.path());
    let backend = Gated::new(LocalFsBackend::new(td.path()).unwrap());
    backend.arm_at(Op::Open, "stub").release();
    let reopen = backend.arm_at(Op::Open, "stub");
    let state = server_on(
        crate::Share::new("home", backend)
            .public()
            .named_streams(true),
    );
    let mut client = Client::new(&state).await;
    let file = client
        .open(Create::new("stub").access(DELETE, SHARE_ALL))
        .await;
    let status = tokio::select! {
        status = client.rename(file, ":other", false) => status,
        () = reopen.reached() => {
            let size = fs::symlink_metadata(td.path().join("stub")).unwrap().len();
            panic!("rename reached reopen with {size} bytes in the default stream");
        }
    };
    assert_eq!(status, crate::ntstatus::STATUS_IO_REPARSE_TAG_NOT_HANDLED);
    reopen.release();
    for (name, expected) in [("stub", b"original"), ("stub:notes", b"contents")] {
        let mut raw = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(td.path().join(name))
            .unwrap();
        if name == "stub" {
            assert_eq!(attribute_tag(&raw).unwrap().reparse_tag, 0x42);
            let streams = crate::fs::windows_streams::list(&raw).unwrap();
            assert_eq!(streams.len(), 1);
            assert_eq!(streams[0].name.as_str(), "notes");
        }
        let mut data = Vec::new();
        raw.read_to_end(&mut data).unwrap();
        assert_eq!(data, expected);
    }
    assert_eq!(client.rename(file, "moved", false).await, 0);
    client.close(file).await;
    assert!(td.path().join("moved").try_exists().unwrap());
}

#[tokio::test]
async fn non_surrogate_reparse_data_open_refused() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        make_stub(td.path());

        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        for options in [
            reading(),
            opts(OpenIntent::Open),
            opts(OpenIntent::Create),
            opts(OpenIntent::OpenOrCreate),
            opts(OpenIntent::Truncate),
            opts(OpenIntent::OverwriteOrCreate),
        ] {
            let opened = backend.open(&path("stub"), options).await.map(drop);
            assert!(
                matches!(opened, Err(SmbError::SpecialFile)),
                "{options:?}: {opened:?}"
            );
        }
        assert_eq!(listed(&backend, "").await, ["stub"]);
        backend
            .rename(&path("stub"), &path("moved"), false)
            .await
            .unwrap();
        assert_eq!(listed(&backend, "").await, ["moved"]);
        let dir = open_dir(&reach(td.path(), root));
        let err = dir
            .open_with("moved", OpenOptions::new().read(true))
            .map(drop)
            .unwrap_err();
        assert!(matches!(io_to_smb(err), SmbError::SpecialFile));
        assert_eq!(dir.metadata("moved").unwrap().len(), 8);
        let stream = "notes".parse().unwrap();
        let peeked = crate::fs::windows_streams::peek_entries(
            &dir,
            &[("moved".to_owned(), vec![(stream, 8)])],
        );
        assert_eq!(peeked, [vec![None]]);
        backend.unlink(&path("moved")).await.unwrap();
        assert!(listed(&backend, "").await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn a_link_of_a_kind_the_share_does_not_follow_is_a_special_file() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        std::fs::write(td.path().join("a.txt"), b"one").unwrap();
        lx_symlink(&td.path().join("lx"), "a.txt");
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        for options in [reading(), opts(OpenIntent::OpenOrCreate)] {
            let opened = backend.open(&path("lx"), options).await.map(drop);
            assert!(matches!(opened, Err(SmbError::SpecialFile)), "{opened:?}");
        }
        assert_eq!(listed(&backend, "").await, ["a.txt", "lx"]);
    })
    .await;
}

/// The names `backend` lists in `dir`, sorted.
pub(in crate::fs) async fn listed(backend: &LocalFsBackend, dir: &str) -> Vec<String> {
    let (handle, _) = backend
        .open(&path(dir), dir_opts(OpenIntent::Open))
        .await
        .unwrap();
    let mut names: Vec<String> = handle
        .list_dir(None)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.info.name)
        .collect();
    handle.close().await.unwrap();
    names.sort();
    names
}

/// The backend reaches its share root through its own path, and through
/// a UNC path, the administrative share of the drive of a local directory.
#[tokio::test]
async fn a_share_root_on_a_unc_path_works_as_a_local_one() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();

        let (file, _) = backend
            .open(&path("f.txt"), opts(OpenIntent::Create))
            .await
            .unwrap();
        assert_eq!(file.write(0, b"data").await.unwrap(), 4);
        file.close().await.unwrap();
        let (dir, _) = backend
            .open(&path("d"), dir_opts(OpenIntent::Create))
            .await
            .unwrap();
        dir.close().await.unwrap();
        assert_eq!(listed(&backend, "").await, ["d", "f.txt"]);

        backend
            .rename(&path("f.txt"), &path("d\\g.txt"), false)
            .await
            .unwrap();
        assert_eq!(listed(&backend, "").await, ["d"]);
        assert_eq!(listed(&backend, "d").await, ["g.txt"]);
        let (file, _) = backend.open(&path("d\\g.txt"), reading()).await.unwrap();
        assert_eq!(&file.read(0, 16).await.unwrap()[..], b"data");
        file.close().await.unwrap();
        assert_eq!(
            std::fs::read(td.path().join("d").join("g.txt")).unwrap(),
            b"data"
        );

        backend.unlink(&path("d\\g.txt")).await.unwrap();
        backend.unlink(&path("d")).await.unwrap();
        assert!(listed(&backend, "").await.is_empty());
        // Deletes through an SMB share go through a hidden directory of
        // the share root, which stays, empty.
        match root {
            Root::Local => assert!(host_names(td.path()).is_empty()),
            Root::Unc => {
                assert_eq!(host_names(td.path()), [".smb-deleted"]);
                let trash = td.path().join(".smb-deleted");
                assert!(host_names(&trash).is_empty());
                let attributes = std::fs::metadata(&trash).unwrap().file_attributes();
                assert_ne!(attributes & FILE_ATTRIBUTE_HIDDEN, 0);
            }
        }
    })
    .await;
}

/// Extended attributes set through a share root on a UNC path read back
/// through it, and are those of the file on the host.
#[tokio::test]
async fn extended_attributes_round_trip_on_a_unc_root() {
    let td = scratch_dir();
    std::fs::write(td.path().join("f.txt"), b"data").unwrap();
    let backend = LocalFsBackend::new(on_admin_share(td.path())).unwrap();
    assert!(backend.capabilities().extended_attributes);
    let eas = [
        crate::Ea::new("TAG", b"x".to_vec()),
        crate::Ea::new("COLOR", vec![0, 1, 2, 255]),
    ];
    let (file, _) = backend
        .open(&path("f.txt"), opts(OpenIntent::Open))
        .await
        .unwrap();
    file.set_eas(&eas).await.unwrap();
    let mut read = file.eas().await.unwrap();
    file.close().await.unwrap();
    read.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(read, [eas[1].clone(), eas[0].clone()]);

    let local = LocalFsBackend::new(td.path()).unwrap();
    let (file, _) = local.open(&path("f.txt"), reading()).await.unwrap();
    let mut on_host = file.eas().await.unwrap();
    file.close().await.unwrap();
    on_host.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(on_host, read);
    assert_eq!(std::fs::read(td.path().join("f.txt")).unwrap(), b"data");
}

/// Files and directories made while another program opens their names in
/// the other case, as a virus scanner does, keep the case they were made
/// in.
#[tokio::test]
async fn names_made_while_another_program_opens_them_in_the_other_case_keep_their_case() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        for i in 0..60 {
            let sub = format!("s{i}");
            std::fs::create_dir(td.path().join(&sub)).unwrap();
            let opener = Opener::start(vec![on_admin_share(&td.path().join(&sub)).join("F")]);
            let options = if i < 30 {
                opts(OpenIntent::Create)
            } else {
                dir_opts(OpenIntent::Create)
            };
            let (made, _) = backend
                .open(&path(&format!("{sub}\\f")), options)
                .await
                .unwrap();
            made.close().await.unwrap();
            opener.stop();
            assert_eq!(host_names(&td.path().join(&sub)), ["f"], "{sub}");
            assert_eq!(listed(&backend, &sub).await, ["f"], "{sub}");
        }
    })
    .await;
}

/// A rename that changes only the case of a file or a directory gives it
/// that case while another handle holds it under the new case, and the
/// held handle still reads the file.
#[tokio::test]
async fn a_case_only_rename_changes_the_case_while_the_new_case_is_held() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        std::fs::create_dir(td.path().join("s")).unwrap();
        std::fs::write(td.path().join("s").join("d"), b"data").unwrap();
        std::fs::create_dir_all(td.path().join("t").join("d")).unwrap();
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        for sub in ["s", "t"] {
            let held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(SHARE_ALL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(reach(&td.path().join(sub), root).join("D"))
                .unwrap();
            backend
                .rename(
                    &path(&format!("{sub}\\d")),
                    &path(&format!("{sub}\\D")),
                    false,
                )
                .await
                .unwrap();
            assert_eq!(host_names(&td.path().join(sub)), ["D"], "{sub}");
            if sub == "s" {
                let mut data = Vec::new();
                (&held).read_to_end(&mut data).unwrap();
                assert_eq!(data, b"data");
            }
        }
    })
    .await;
}

/// A rename of a path to itself gives the entry the case of that path.
#[tokio::test]
async fn a_rename_of_a_path_to_itself_gives_the_entry_its_case() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        std::fs::write(td.path().join("d"), b"x").unwrap();
        std::fs::create_dir(td.path().join("e")).unwrap();
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        backend.rename(&path("D"), &path("D"), false).await.unwrap();
        backend.rename(&path("E"), &path("E"), false).await.unwrap();
        assert_eq!(host_names(td.path()), ["D", "E"]);
    })
    .await;
}

fn rename_source() -> Create<'static> {
    Create::new("d")
        .access(DELETE, SHARE_ALL)
        .options(FILE_DIRECTORY_FILE)
}

#[tokio::test]
async fn alias_83_open_blocks_rename_and_rebases() {
    use crate::ntstatus::{STATUS_ACCESS_DENIED, STATUS_SUCCESS};
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DELETE_ON_CLOSE, FileAlternateNameInformation,
    };

    fn short_name(path: &Path) -> Option<String> {
        let file = fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        let name = match query_name(&file, FileAlternateNameInformation) {
            Ok(name) => name?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => panic!("cannot query 8.3 name for {path:?}: {e}"),
        };
        let short = String::from_utf16(&name).unwrap();
        assert!(!short.eq_ignore_ascii_case(path.file_name().unwrap().to_str().unwrap()));
        Some(short)
    }

    let td = scratch_dir();
    let dir = td.path().join("longdirectoryname");
    let target = dir.join("longfilename.txt");
    fs::create_dir(&dir).unwrap();
    fs::write(&target, b"original").unwrap();
    fs::write(td.path().join("other.txt"), b"other").unwrap();
    let (Some(parent), Some(leaf)) = (short_name(&dir), short_name(&target)) else {
        assert!(
            std::env::var_os("SMB_TEST_REQUIRE_8DOT3").is_none(),
            "the test volume must provide 8.3 names"
        );
        eprintln!("skipping short-name checks because the volume supplied no 8.3 name");
        return;
    };
    let alias = format!(r"{parent}\{leaf}");
    let long = r"longdirectoryname\longfilename.txt";

    let sibling = dir.join("sibling.txt");
    fs::hard_link(&target, &sibling).unwrap();
    let local = LocalFsBackend::new(td.path()).unwrap();
    for replace in [true, false] {
        for (from, to) in [(alias.as_str(), long), (long, alias.as_str())] {
            local.rename(&path(from), &path(to), replace).await.unwrap();
            for name in [&target, &sibling, &td.path().join(&alias)] {
                assert_eq!(fs::read(name).unwrap(), b"original", "{from} to {to}");
            }
        }
    }
    fs::remove_file(sibling).unwrap();

    let backend = Gated::new(LocalFsBackend::new(td.path()).unwrap());
    let rename = backend.arm(Op::Rename);
    let state = server_on(crate::Share::new("home", backend).public());
    let mut owner = Client::new(&state).await;
    let mut other = Client::new(&state).await;
    let held = owner
        .open(
            Create::new(&alias)
                .access(DELETE | FILE_READ_DATA, SHARE_ALL)
                .options(FILE_DELETE_ON_CLOSE),
        )
        .await;

    // Windows can refuse a directory rename itself. Both denials must come from SMB.
    let parent = Create::new("longdirectoryname").options(FILE_DIRECTORY_FILE);
    for (from, to, replace) in [
        (Create::new("other.txt"), long, true),
        (parent, "renameddir", false),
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
    assert!(!td.path().join("renameddir").try_exists().unwrap());

    let file = other
        .open(Create::new(long).access(DELETE, SHARE_ALL))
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
}

#[tokio::test]
async fn case_only_rename_of_a_readonly_directory_waits_for_an_open_child() {
    let td = scratch_dir();
    let dir = td.path().join("d");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("child"), b"original").unwrap();
    let held = fs::File::open(dir.join("child")).unwrap();
    let mut permissions = fs::metadata(&dir).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&dir, permissions).unwrap();
    let backend = Gated::new(LocalFsBackend::new(td.path()).unwrap());
    let first = backend.arm(Op::Rename);
    let retry = backend.arm(Op::Rename);
    let state = server_on(crate::Share::new("home", backend).public());
    let mut owner = Client::new(&state).await;
    let source = owner.open(rename_source()).await;
    let release = async {
        first.reached().await;
        first.release();
        retry.reached().await;
        assert_eq!(host_names(td.path()), ["d"]);
        drop(held);
        retry.release();
    };
    let status = {
        let mut rename = std::pin::pin!(owner.rename(source, "D", false));
        tokio::select! {
            status = &mut rename => panic!("rename returned {status:#x} without retrying"),
            () = release => rename.await,
        }
    };
    assert_eq!(status, crate::ntstatus::STATUS_SUCCESS);
    owner.close(source).await;
    assert_eq!(host_names(td.path()), ["D"]);
    assert_eq!(fs::read(dir.join("child")).unwrap(), b"original");
}

#[tokio::test]
async fn refused_rename_leaves_a_replacement_at_the_source() {
    let td = scratch_dir();
    let dir = td.path().join("d");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("child"), b"original").unwrap();
    let held = fs::File::open(dir.join("child")).unwrap();
    let backend = Gated::new(LocalFsBackend::new(td.path()).unwrap());
    let refused = backend.arm_after(Op::Rename);
    let state = server_on(crate::Share::new("home", backend).public());
    let mut owner = Client::new(&state).await;
    let source = owner.open(rename_source()).await;
    let replace = async {
        refused.reached().await;
        assert!(dir.try_exists().unwrap());
        drop(held);
        fs::rename(&dir, td.path().join("original")).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("child"), b"replacement").unwrap();
        refused.release();
    };
    let (status, ()) = tokio::join!(owner.rename(source, "e", false), replace);
    owner.close(source).await;
    assert_eq!(status, crate::ntstatus::STATUS_OBJECT_NAME_NOT_FOUND);
    assert_eq!(fs::read(dir.join("child")).unwrap(), b"replacement");
    assert_eq!(
        fs::read(td.path().join("original/child")).unwrap(),
        b"original"
    );
    assert!(!td.path().join("e").try_exists().unwrap());
}

fn with_restricted_workers(test: impl Future<Output = ()>) {
    // SeRestorePrivilege can allow a rename despite the parent's ACL. Give
    // each filesystem worker its own unprivileged token until thread exit.
    fn restrict_worker() {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            AdjustTokenPrivileges, ImpersonateSelf, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

        let mut token = null_mut();
        // SAFETY: OpenThreadToken initializes token on success. With all
        // privileges disabled, no privilege buffers are read or written.
        unsafe {
            assert_ne!(ImpersonateSelf(SecurityImpersonation), 0);
            assert_ne!(
                OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, 1, &mut token),
                0
            );
            let ok = AdjustTokenPrivileges(token, 1, null(), 0, null_mut(), null_mut());
            CloseHandle(token);
            assert_ne!(ok, 0);
        }
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_start(restrict_worker)
        .build()
        .unwrap()
        .block_on(test);
}

fn acl(path: &Path, args: &[&str]) {
    assert!(
        std::process::Command::new("icacls.exe")
            .arg(path)
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    );
}

async fn denied_once(root: &Path, create: Create<'_>, to: &str, replace: bool) {
    let backend = Gated::new(LocalFsBackend::new(root).unwrap());
    let first = backend.arm(Op::Rename);
    let second = backend.arm(Op::Rename);
    let state = server_on(crate::Share::new("home", backend).public());
    let mut owner = Client::new(&state).await;
    let source = owner.open(create).await;
    let start = Instant::now();
    let mut attempted = false;
    let attempts = async {
        first.reached().await;
        attempted = true;
        first.release();
        second.reached().await;
    };
    let result = tokio::select! {
        status = owner.rename(source, to, replace) => Some(status),
        () = attempts => None,
    };
    let elapsed = start.elapsed();
    owner.close(source).await;
    assert!(attempted, "rename to {to} did not reach the backend");
    assert_eq!(result, Some(crate::ntstatus::STATUS_ACCESS_DENIED), "{to}");
    assert!(elapsed < Duration::from_millis(200), "{elapsed:?}");
}

#[test]
fn destination_acl_denial_is_not_retried() {
    with_restricted_workers(async {
        let td = scratch_dir();
        let dest = td.path().join("dest");
        fs::create_dir(&dest).unwrap();
        fs::create_dir(td.path().join("d")).unwrap();
        fs::write(td.path().join("f"), b"data").unwrap();
        for (create, to) in [
            (rename_source(), r"dest\d"),
            (Create::new("f").access(DELETE, SHARE_ALL), r"dest\f"),
        ] {
            acl(&dest, &["/deny", "*S-1-1-0:(WD,AD)"]);
            denied_once(td.path(), create, to, false).await;
            acl(&dest, &["/reset"]);
            assert!(td.path().join("d").is_dir());
            assert_eq!(fs::read(td.path().join("f")).unwrap(), b"data");
            assert!(!td.path().join(to).try_exists().unwrap());
        }
    });
}

fn check_replacement_denial(readonly: bool) {
    with_restricted_workers(async {
        let td = scratch_dir();
        let dest = td.path().join("dest");
        let target = dest.join("target");
        fs::create_dir(&dest).unwrap();
        fs::write(td.path().join("f"), b"data").unwrap();
        fs::write(&target, b"original").unwrap();
        let permissions = fs::metadata(&target).unwrap().permissions();
        if readonly {
            let mut protected = permissions.clone();
            protected.set_readonly(true);
            fs::set_permissions(&target, protected).unwrap();
        } else {
            acl(&dest, &["/deny", "*S-1-1-0:(DC)"]);
            acl(&target, &["/deny", "*S-1-1-0:(DE)"]);
        }
        let create = Create::new("f").access(DELETE, SHARE_ALL);
        denied_once(td.path(), create, r"dest\target", true).await;
        if readonly {
            fs::set_permissions(&target, permissions).unwrap();
        } else {
            acl(&target, &["/reset"]);
            acl(&dest, &["/reset"]);
        }
        assert_eq!(fs::read(td.path().join("f")).unwrap(), b"data");
        assert_eq!(fs::read(target).unwrap(), b"original");
    });
}

#[test]
fn replacement_acl_denial_is_not_retried() {
    check_replacement_denial(false);
}

#[test]
fn replacement_of_a_readonly_file_is_not_retried() {
    check_replacement_denial(true);
}

#[tokio::test]
async fn refused_rename_retry_does_not_block_concurrent_create() {
    let td = scratch_dir();
    std::fs::create_dir(td.path().join("d")).unwrap();
    std::fs::write(td.path().join("d/f"), b"data").unwrap();
    let held = std::fs::File::open(td.path().join("d/f")).unwrap();
    let backend = Gated::new(LocalFsBackend::new(td.path()).unwrap());
    let first = backend.arm(Op::Rename);
    let state = server_on(crate::Share::new("home", backend).public());
    let mut owner = Client::new(&state).await;
    let mut other = Client::new(&state).await;
    let dir = owner.open(rename_source()).await;

    let create = async {
        first.reached().await;
        first.release();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        let file = other
            .open(Create::new("other").disposition(FILE_CREATE))
            .await;
        let took = started.elapsed();
        drop(held);
        other.close(file).await;
        took
    };
    let (status, took) = tokio::join!(owner.rename(dir, "e", false), create);
    assert!(took < Duration::from_millis(250), "CREATE took {took:?}");
    assert_eq!(status, crate::ntstatus::STATUS_SUCCESS);
    owner.close(dir).await;
    assert_eq!(std::fs::read(td.path().join("e/f")).unwrap(), b"data");
    assert!(!td.path().join("d").exists());
}

async fn check_blocked_rename(backend: &impl ShareBackend) {
    let (from, to) = (path("d"), path("e"));
    let started = Instant::now();
    let refused = backend.rename_entry(&from, &to, false).await.unwrap_err();
    let took = started.elapsed();
    assert!(RetryRename::matches(&refused), "{refused:?}");
    assert!(took < Duration::from_millis(250), "{took:?}");

    let started = Instant::now();
    let refused = backend.rename(&from, &to, false).await;
    let took = started.elapsed();
    assert!(
        matches!(refused, Err(SmbError::AccessDenied)),
        "{refused:?}"
    );
    assert!(
        (RENAME_WAIT - Duration::from_millis(50)..RENAME_WAIT + Duration::from_millis(500))
            .contains(&took),
        "{took:?}"
    );
}

#[tokio::test]
async fn a_directory_rename_waits_for_a_file_open_below_it() {
    on_each_root_async(|root| async move {
        let td = scratch_dir();
        std::fs::create_dir(td.path().join("d")).unwrap();
        std::fs::write(td.path().join("d/f"), b"x").unwrap();
        let held = std::fs::File::open(td.path().join("d/f")).unwrap();
        let backend = LocalFsBackend::new(reach(td.path(), root)).unwrap();
        check_blocked_rename(&backend).await;

        let state = server_on(crate::Share::new("home", backend).public());
        let mut owner = Client::new(&state).await;
        let dir = owner.open(rename_source()).await;
        let started = Instant::now();
        let refused = owner.rename(dir, "e", false).await;
        let took = started.elapsed();
        assert_eq!(refused, crate::ntstatus::STATUS_ACCESS_DENIED);
        assert!(
            (RENAME_WAIT - Duration::from_millis(50)..RENAME_WAIT + Duration::from_millis(500))
                .contains(&took),
            "{took:?}"
        );
        assert!(!td.path().join("e").exists());
        assert_eq!(std::fs::read(td.path().join("d/f")).unwrap(), b"x");

        let release = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(held);
        };
        let (status, ()) = tokio::join!(owner.rename(dir, "e", false), release);
        assert_eq!(status, crate::ntstatus::STATUS_SUCCESS);
        owner.close(dir).await;
        assert_eq!(std::fs::read(td.path().join("e/f")).unwrap(), b"x");
    })
    .await;
}

#[cfg(feature = "encryption")]
#[tokio::test]
async fn a_layered_directory_rename_waits_for_a_file_open_below_it() {
    use crate::encrypted::testing::{clear_over, names_over};

    for encrypted in [false, true] {
        for released in [true, false] {
            let td = scratch_dir();
            let inner = LocalFsBackend::new(on_admin_share(td.path())).unwrap();
            let backend = if encrypted {
                names_over(inner).await
            } else {
                clear_over(inner).await
            };
            let (made, _) = backend
                .open(&path("d"), dir_opts(OpenIntent::Create))
                .await
                .unwrap();
            made.close().await.unwrap();
            let (made, _) = backend
                .open(&path("d\\f"), opts(OpenIntent::Create))
                .await
                .unwrap();
            made.write(0, b"data").await.unwrap();
            made.close().await.unwrap();
            // The directory the layer stored, and the file in it.
            let stored: Vec<PathBuf> = std::fs::read_dir(td.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|at| at.is_dir() && !at.ends_with(".smb-deleted"))
                .collect();
            assert_eq!(stored.len(), 1, "{stored:?}");
            let stored = &stored[0];
            let child = std::fs::read_dir(stored)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|at| at.is_file())
                .unwrap();
            let names = host_names(stored);

            let what = format!("encrypted names {encrypted}, released {released}");
            let held = std::fs::File::open(&child).unwrap();
            check_blocked_rename(&backend).await;

            let backend = Gated::new(backend);
            let first = backend.arm_after(Op::Rename);
            let state = server_on(crate::Share::new("home", backend).public());
            let mut owner = Client::new(&state).await;
            let dir = owner.open(rename_source()).await;
            if released {
                let release = async {
                    first.reached().await;
                    drop(held);
                    first.release();
                };
                let (status, ()) = tokio::join!(owner.rename(dir, "e", false), release);
                assert_eq!(status, crate::ntstatus::STATUS_SUCCESS, "{what}");
                assert!(!stored.exists(), "{what}");
            } else {
                first.release();
                let started = Instant::now();
                let status = owner.rename(dir, "e", false).await;
                assert_eq!(status, crate::ntstatus::STATUS_ACCESS_DENIED, "{what}");
                assert!(
                    started.elapsed() >= RENAME_WAIT - Duration::from_millis(50),
                    "{what}"
                );
                drop(held);
                assert_eq!(host_names(stored), names, "{what}");
            }
            owner.close(dir).await;
        }
    }
}

/// Makes the steps of name corrections act as `hook` says for as long as
/// it lives.
struct SettleHook;

impl SettleHook {
    fn set(hook: impl Fn(Step, &[u16]) -> Option<io::Error> + Send + 'static) -> Self {
        *SETTLE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(hook));
        Self
    }

    /// Corrections of `name`, an entry of the host directory `at`, find it
    /// stored as `stored`, and each of `refused` fails: a reopen with a
    /// sharing violation, a rename with access denied.
    fn misspell(
        at: &Path,
        name: &'static str,
        stored: &'static str,
        refused: &'static [Step],
    ) -> Self {
        Self::misspell_or_take(at, name, stored, refused, false)
    }

    /// As [`SettleHook::misspell`] does; with `taken`, another file takes
    /// `name` before the rename to it.
    fn misspell_or_take(
        at: &Path,
        name: &'static str,
        stored: &'static str,
        refused: &'static [Step],
        taken: bool,
    ) -> Self {
        let at = at.to_path_buf();
        Self::set(move |step, requested| {
            if requested != name.encode_utf16().collect::<Vec<_>>() {
                return None;
            }
            // A failure here shows in what the host lists afterwards.
            let _ = match step {
                Step::Check => std::fs::rename(at.join(name), at.join(stored)),
                Step::Requested if taken => std::fs::write(at.join(name), b"theirs"),
                _ => Ok(()),
            };
            refused.contains(&step).then(|| {
                io::Error::from_raw_os_error(if step == Step::Reopen {
                    ERROR_SHARING_VIOLATION
                } else {
                    ERROR_ACCESS_DENIED
                })
            })
        })
    }
}

impl Drop for SettleHook {
    fn drop(&mut self) {
        *SETTLE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

/// The lines of `logs` at `level`.
fn lines_at(logs: &crate::tests::logs::Logs, level: &str) -> Vec<String> {
    let marker = format!(" {level} ");
    logs.text()
        .lines()
        .filter(|line| line.contains(&marker))
        .map(str::to_string)
        .collect()
}

/// On a share root on a UNC path, a name the server stored in another case
/// that cannot be corrected is reported as the call it came from: a
/// case-only rename fails and changes nothing, a create or a move to
/// another name succeeds under the stored case with a warning, an entry
/// left under its temporary name fails the call with an error logged, and
/// a create whose name is taken meanwhile fails and leaves nothing. One
/// test runs every case, as the hook is shared.
#[tokio::test]
async fn names_that_cannot_be_corrected_are_reported_by_what_named_them() {
    use crate::tests::logs::Logs;

    let td = scratch_dir();
    let dir = open_dir(&on_admin_share(td.path()));
    let host = td.path();
    let logs = Logs::new();

    std::fs::write(host.join("cased"), b"x").unwrap();
    {
        let _hook = SettleHook::misspell(host, "CASED", "cased", &[Step::Aside]);
        let refused = dir.rename("cased", &dir, "CASED").unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
    }
    assert_eq!(host_names(host), ["cased"]);
    assert!(lines_at(&logs, "WARN").is_empty(), "{}", logs.text());
    std::fs::remove_file(host.join("cased")).unwrap();

    let expect_warning = |requested: &str, stored: &str| {
        let warnings = lines_at(&logs, "WARN");
        assert!(
            warnings
                .iter()
                .any(|line| line.contains(&format!("requested={requested}"))
                    && line.contains(&format!("stored={stored}"))),
            "{}",
            logs.text()
        );
    };

    std::fs::write(host.join("from"), b"x").unwrap();
    {
        let _hook = SettleHook::misspell(host, "moved", "MOVED", &[Step::Aside]);
        dir.rename("from", &dir, "moved").unwrap();
    }
    assert_eq!(host_names(host), ["MOVED"]);
    expect_warning("moved", "MOVED");
    std::fs::remove_file(host.join("MOVED")).unwrap();

    for (name, stored, refused) in [
        ("held", "HELD", &[Step::Reopen][..]),
        ("aside", "ASIDE", &[Step::Aside][..]),
        ("back", "BACK", &[Step::Requested][..]),
    ] {
        {
            let _hook = SettleHook::misspell(host, name, stored, refused);
            create(&dir, name, b"x");
        }
        assert_eq!(host_names(host), [stored], "{name}");
        expect_warning(name, stored);
        std::fs::remove_file(host.join(stored)).unwrap();
    }

    {
        let _hook = SettleHook::misspell(host, "lost", "LOST", &[Step::Requested, Step::Restore]);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        let refused = dir.open_with("lost", &options).map(drop).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
    }
    let left = host_names(host);
    assert_eq!(left.len(), 1, "{left:?}");
    let aside = &left[0];
    assert!(
        aside.len() == 37
            && aside.starts_with("~smb-")
            && aside[5..].bytes().all(|b| b.is_ascii_hexdigit()),
        "{aside}"
    );
    let errors = lines_at(&logs, "ERROR");
    assert!(
        errors
            .iter()
            .any(|line| line.contains("requested=lost") && line.contains(aside.as_str())),
        "{}",
        logs.text()
    );

    // A create whose name another program takes during the correction
    // fails with a sharing violation, and the entry it made is deleted.
    let td = scratch_dir();
    let backend = LocalFsBackend::new(on_admin_share(td.path())).unwrap();
    let opened = {
        let _hook = SettleHook::misspell_or_take(td.path(), "taken", "TAKEN", &[], true);
        backend
            .open(&path("taken"), opts(OpenIntent::Create))
            .await
            .map(drop)
    };
    assert!(matches!(opened, Err(SmbError::Sharing)), "{opened:?}");
    assert_eq!(host_names(td.path()), [".smb-deleted", "taken"]);
    assert_eq!(std::fs::read(td.path().join("taken")).unwrap(), b"theirs");
    assert!(host_names(&td.path().join(".smb-deleted")).is_empty());
}
