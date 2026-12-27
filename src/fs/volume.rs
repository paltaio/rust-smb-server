//! Host queries about the volume and directory behind a share: size, free
//! space, serial number and the case rule of name lookups.

use std::io;
#[cfg(windows)]
use std::os::windows::io::AsHandle;

use super::dir::Dir;
use crate::backend::VolumeInfo;

/// Size and identity of the volume holding `dir`. `root_dev` is the host
/// device of `dir`, used for the serial number where the host reports no
/// filesystem id.
#[cfg(unix)]
pub(super) fn volume_info(dir: &Dir, root_dev: Option<u64>) -> io::Result<VolumeInfo> {
    crate::host::volume_info_of(dir, root_dev)
}

/// Size and identity of the volume holding `dir`.
#[cfg(windows)]
pub(super) fn volume_info(dir: &Dir, _root_dev: Option<u64>) -> io::Result<VolumeInfo> {
    crate::host::volume_info_of(dir)
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn macos_64bit_fstatfs_handles_over_16_tib() {
    let temp = tempfile::tempdir().unwrap();
    let dir = Dir::open_ambient_dir(temp.path(), super::dir::ambient_authority()).unwrap();
    let st = rustix::fs::fstatvfs(&dir).unwrap();
    let mut fs = rustix::fs::fstatfs(&dir).unwrap();
    let check = |info: VolumeInfo| {
        assert!(info.bytes_per_sector <= 4096);
        assert!(info.total_allocation_units > 0);
        assert!(info.caller_available_allocation_units > 0);
        assert!(info.actual_available_allocation_units > 0);
        assert_eq!(info.total_allocation_units, fs.f_blocks);
        assert_eq!(info.allocation_unit(), u64::from(fs.f_bsize));
        assert_eq!(info.serial_number, (st.f_fsid ^ (st.f_fsid >> 32)) as u32);
    };
    check(volume_info(&dir, None).unwrap());
    #[cfg(feature = "s3")]
    {
        let cache = crate::s3::cachedir::CacheDir::open(temp.path(), "identity").unwrap();
        check(cache.volume_info().unwrap());
    }

    fs.f_blocks = (1_u64 << 33) + 1234;
    fs.f_bfree = (1_u64 << 32) + 9012;
    fs.f_bavail = (1_u64 << 32) + 5678;
    for size in [4096, 131_072] {
        fs.f_bsize = size;
        let info = crate::host::macos_volume_info(&st, &fs, st.f_fsid);
        assert_eq!(info.bytes_per_sector, 4096);
        assert_eq!(info.sectors_per_allocation_unit, size / 4096);
        for (reported, blocks) in [
            (info.total_allocation_units, fs.f_blocks),
            (info.actual_available_allocation_units, fs.f_bfree),
            (info.caller_available_allocation_units, fs.f_bavail),
        ] {
            assert_eq!(reported * info.allocation_unit(), blocks * u64::from(size));
        }
    }
}

/// The file system flags and name of the volume `file` is open on.
#[cfg(windows)]
pub(super) fn volume_of(file: &impl AsHandle) -> Option<(u32, String)> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;

    let handle = file.as_handle().as_raw_handle();
    let mut flags = 0u32;
    let mut name = [0u16; 64];
    // SAFETY: `handle` stays open while `file` is borrowed, `flags` is a live
    // local and `name` a live buffer of the length passed; the other buffers
    // are null with size 0.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            handle,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    let len = name.iter().position(|&u| u == 0).unwrap_or(name.len());
    (ok != 0).then(|| (flags, String::from_utf16_lossy(&name[..len])))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NameLookup {
    /// The kernel matches only the stored bytes. All other cases need a scan.
    Exact,
    CaseSensitive,
    CaseInsensitive,
}

#[cfg(target_os = "linux")]
enum FlagsProbe {
    Flags(u32),
    Unsupported,
    Unavailable,
}

#[cfg(target_os = "linux")]
impl FlagsProbe {
    fn read(dir: &Dir) -> Self {
        use rustix::io::Errno;

        // The flags ioctl needs a descriptor opened for reading.
        let Ok(file) = dir.open(".") else {
            return Self::Unavailable;
        };
        match rustix::fs::ioctl_getflags(&file) {
            Ok(flags) => Self::Flags(flags.bits()),
            Err(Errno::NOTTY | Errno::OPNOTSUPP) => Self::Unsupported,
            Err(_) => Self::Unavailable,
        }
    }
}

#[cfg(target_os = "linux")]
const FS_ENCRYPT_FL: u32 = 0x0000_0800;
#[cfg(target_os = "linux")]
const FS_CASEFOLD_FL: u32 = 0x4000_0000;

#[cfg(target_os = "linux")]
impl NameLookup {
    pub(super) fn case_sensitive(self) -> bool {
        self != Self::CaseInsensitive
    }

    // A case-sensitive lookup can still normalize the spelling of a name.
    fn from_probes(magic: Option<u32>, flags: FlagsProbe) -> Self {
        use FlagsProbe::{Flags, Unsupported};

        const TMPFS_MAGIC: u32 = 0x0102_1994;
        const RAMFS_MAGIC: u32 = 0x8584_58f6;
        const BTRFS_SUPER_MAGIC: u32 = 0x9123_683e;
        const EXT4_SUPER_MAGIC: u32 = 0xef53;
        const F2FS_SUPER_MAGIC: u32 = 0xf2f5_2010;
        const MSDOS_SUPER_MAGIC: u32 = 0x4d44;
        const EXFAT_SUPER_MAGIC: u32 = 0x2011_bab0;

        match (magic, flags) {
            (_, Flags(bits)) if bits & FS_CASEFOLD_FL != 0 => Self::CaseInsensitive,
            (Some(MSDOS_SUPER_MAGIC | EXFAT_SUPER_MAGIC), _) => Self::CaseInsensitive,
            (Some(RAMFS_MAGIC | BTRFS_SUPER_MAGIC), _) => Self::Exact,
            (Some(TMPFS_MAGIC | EXT4_SUPER_MAGIC | F2FS_SUPER_MAGIC), Flags(bits))
                if bits & FS_ENCRYPT_FL == 0 =>
            {
                Self::Exact
            }
            // tmpfs needs inode flag support to enable casefolding.
            (Some(TMPFS_MAGIC), Unsupported) => Self::Exact,
            _ => Self::CaseSensitive,
        }
    }

    #[cfg(test)]
    pub(super) fn encrypted_ext4() -> Self {
        Self::from_probes(
            Some(libc::EXT4_SUPER_MAGIC as u32),
            FlagsProbe::Flags(FS_ENCRYPT_FL),
        )
    }
}

#[cfg(target_os = "linux")]
pub(super) fn name_lookup(dir: &Dir) -> NameLookup {
    let magic = rustix::fs::fstatfs(dir)
        .ok()
        .and_then(|st| u32::try_from(st.f_type).ok());
    NameLookup::from_probes(magic, FlagsProbe::read(dir))
}

#[cfg(target_os = "linux")]
pub(super) fn is_case_sensitive(dir: &Dir) -> bool {
    name_lookup(dir).case_sensitive()
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn direct_lookup_requires_known_byte_exact_names() {
    use FlagsProbe::{Flags, Unavailable, Unsupported};
    use NameLookup::{CaseInsensitive, CaseSensitive, Exact};

    let lookup = NameLookup::from_probes;
    const ZFS_SUPER_MAGIC: u32 = 0x2fc1_2fc1;
    for magic in [
        None,
        Some(0x1234),
        Some(ZFS_SUPER_MAGIC),
        Some(libc::XFS_SUPER_MAGIC as u32),
    ] {
        assert_eq!(lookup(magic, Flags(0)), CaseSensitive);
        assert_eq!(lookup(magic, Flags(FS_CASEFOLD_FL)), CaseInsensitive);
        assert_eq!(lookup(magic, Unavailable), CaseSensitive);
        assert_eq!(lookup(magic, Unsupported), CaseSensitive);
    }
    let btrfs = Some(libc::BTRFS_SUPER_MAGIC as u32);
    assert_eq!(lookup(btrfs, Unavailable), Exact);
    assert_eq!(lookup(btrfs, Flags(FS_CASEFOLD_FL)), CaseInsensitive);
    for (magic, unsupported) in [
        (libc::TMPFS_MAGIC, Exact),
        (libc::EXT4_SUPER_MAGIC, CaseSensitive),
        (libc::F2FS_SUPER_MAGIC, CaseSensitive),
    ] {
        let magic = Some(magic as u32);
        assert_eq!(lookup(magic, Unsupported), unsupported);
        assert_eq!(lookup(magic, Unavailable), CaseSensitive);
        assert_eq!(lookup(magic, Flags(FS_CASEFOLD_FL)), CaseInsensitive);
        assert_eq!(lookup(magic, Flags(FS_ENCRYPT_FL)), CaseSensitive);
        assert_eq!(
            lookup(magic, Flags(FS_ENCRYPT_FL | FS_CASEFOLD_FL)),
            CaseInsensitive
        );
        assert_eq!(lookup(magic, Flags(0)), Exact);
    }
}

/// Whether names in `dir` are looked up case-sensitively, as the volume
/// reports it.
#[cfg(target_os = "macos")]
pub(super) fn is_case_sensitive(dir: &Dir) -> bool {
    use std::os::fd::AsRawFd as _;
    // SAFETY: fpathconf only reads the descriptor, which `dir` keeps open.
    unsafe { libc::fpathconf(dir.as_raw_fd(), libc::_PC_CASE_SENSITIVE) == 1 }
}

/// Whether names in `dir` are looked up case-sensitively: only in
/// directories with the per-directory case-sensitive flag.
#[cfg(windows)]
pub(super) fn is_case_sensitive(dir: &Dir) -> bool {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_CASE_SENSITIVE_INFO, FileCaseSensitiveInfo, GetFileInformationByHandleEx,
    };
    const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x1;

    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    // SAFETY: the handle stays open while `dir` is borrowed, and `info` is a
    // live local of the size passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            dir.as_handle().as_raw_handle(),
            FileCaseSensitiveInfo,
            (&raw mut info).cast(),
            size_of::<FILE_CASE_SENSITIVE_INFO>() as u32,
        )
    };
    ok != 0 && info.Flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0
}

/// Whether names in `dir` are looked up case-sensitively.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(super) fn is_case_sensitive(_dir: &Dir) -> bool {
    true
}
