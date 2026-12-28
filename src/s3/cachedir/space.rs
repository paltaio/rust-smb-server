//! Disk blocks promised to pending files and blocks held for the journal.

use std::fs::{self, File};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tracing::warn;

use super::{CacheDir, VolumeInfo, data, ignore_missing, private_options};

#[derive(Default)]
pub(super) struct Space {
    total: Arc<AtomicU64>,
    // Serialize admissions with journal writes while reserve blocks are exposed.
    reserve: Mutex<Reserve>,
}

#[derive(Default)]
struct Reserve {
    file: Option<File>,
    len: u64,
    target: u64,
}

#[derive(Default)]
pub(in crate::s3) struct Reservation {
    total: Arc<AtomicU64>,
    held: AtomicU64,
    blocked: AtomicBool,
}

impl Reservation {
    // The entry's io lock serializes changes to its own claim. Releasing a
    // claim needs no disk access, even when the overlay drops the entry.
    fn set(&self, need: u64) {
        let old = self.held.swap(need, Relaxed);
        if need > old {
            self.total.fetch_add(need - old, Relaxed);
        } else {
            self.total.fetch_sub(old - need, Relaxed);
        }
    }

    pub(super) fn block(&self) {
        self.blocked.store(true, Relaxed);
    }

    pub(in crate::s3) fn blocked(&self) -> bool {
        self.blocked.load(Relaxed)
    }

    pub(in crate::s3) fn release(&self) {
        self.set(0);
        self.blocked.store(false, Relaxed);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.release();
    }
}

fn free(info: &VolumeInfo) -> u64 {
    info.caller_available_allocation_units
        .saturating_mul(info.allocation_unit())
}

fn rounded(bytes: u64, unit: u64) -> u64 {
    bytes.checked_next_multiple_of(unit).unwrap_or(u64::MAX)
}

impl CacheDir {
    fn reserve(&self) -> MutexGuard<'_, Reserve> {
        self.space
            .reserve
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn reservation(&self) -> Reservation {
        Reservation {
            total: Arc::clone(&self.space.total),
            held: AtomicU64::new(0),
            blocked: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn reserved(&self) -> u64 {
        self.space.total.load(Relaxed)
    }

    pub(in crate::s3) fn admit(
        &self,
        claim: &Reservation,
        len: u64,
        allocated: u64,
    ) -> io::Result<()> {
        let mut reserve = self.reserve();
        reserve.restore(self);
        // Read claims first. A concurrent write can lower both the free
        // block count and its claim between these two observations.
        let others = self.space.total.load(Relaxed) - claim.held.load(Relaxed);
        let info = self.volume_info()?;
        let need = rounded(len, info.allocation_unit()).saturating_sub(allocated);
        if need > free(&info).saturating_sub(others) {
            #[cfg(test)]
            self.hooks.denials.fetch_add(1, Relaxed);
            return Err(io::ErrorKind::StorageFull.into());
        }
        claim.set(need);
        claim.blocked.store(false, Relaxed);
        Ok(())
    }

    /// Keep the claim if the file cannot be measured.
    pub(in crate::s3) fn account(&self, claim: &Reservation, file: &File, len: u64, present: u64) {
        if let Ok(bytes) = allocated(file, present)
            && let Ok(info) = self.volume_info()
        {
            let need = rounded(len, info.allocation_unit()).saturating_sub(bytes);
            claim.set(need.min(claim.held.load(Relaxed)));
        }
    }

    pub(super) fn prepare_reserve(&self) {
        let mut reserve = self.reserve();
        if reserve.file.is_none() {
            // Never write through a link left at the reserve path.
            if let Err(error) = ignore_missing(fs::remove_file(self.root.join("reserve"))) {
                warn!(%error, "could not remove the old cache reserve");
            }
        }
        if let Err(error) = reserve.grow(self) {
            warn!(%error, "could not allocate the cache reserve for records");
        }
    }

    pub(in crate::s3) fn restore_reserve(&self) {
        self.reserve().restore(self);
    }

    /// Keep newly freed blocks available for the tombstone until its write
    /// finishes. Even a partial reserve can prevent a retry.
    pub(super) fn reclaim_guard(&self) -> io::Result<impl Drop + '_> {
        let mut reserve = self.reserve();
        reserve.shrink(u64::MAX)?;
        Ok(reserve)
    }

    /// A metadata-only replacement has no data inode to free for staging.
    pub(super) fn retire_guard(&self) -> io::Result<impl Drop + '_> {
        let mut reserve = self.reserve();
        if reserve.file.take().is_some() {
            reserve.len = 0;
            ignore_missing(fs::remove_file(self.root.join("reserve")))?;
        }
        Ok(reserve)
    }

    pub(super) fn journal(
        &self,
        size: usize,
        mut write: impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut reserve = self.reserve();
        let promised = self.space.total.load(Relaxed);
        let info = self.volume_info()?;
        let available = free(&info).saturating_sub(promised);
        let need = rounded(size as u64, info.allocation_unit());
        let short = need.saturating_sub(available);
        if promised != 0 && short > reserve.len {
            return Err(io::ErrorKind::StorageFull.into());
        }
        reserve.shrink(short)?;
        let mut result = write();
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::StorageFull)
            && reserve.len > 0
        {
            reserve.shrink(u64::MAX)?;
            result = write();
        }
        if !result
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::StorageFull)
        {
            reserve.restore(self);
        }
        result
    }
}

impl Reserve {
    fn shrink(&mut self, bytes: u64) -> io::Result<()> {
        if bytes != 0
            && let Some(file) = &self.file
        {
            let len = self.len.saturating_sub(bytes);
            file.set_len(len)?;
            self.len = len;
        }
        Ok(())
    }

    fn restore(&mut self, cache: &CacheDir) {
        if self.file.is_none() || self.len < self.target {
            let _ = self.grow(cache);
        }
    }

    fn grow(&mut self, cache: &CacheDir) -> io::Result<()> {
        let promised = cache.space.total.load(Relaxed);
        let info = cache.volume_info()?;
        let unit = info.allocation_unit();
        self.target = (4 << 20).min(info.total_allocation_units.saturating_mul(unit) / 8);
        let available = free(&info).saturating_sub(promised);
        if self.file.is_none() {
            self.file = Some(
                private_options()
                    .write(true)
                    .create_new(true)
                    .open(cache.root.join("reserve"))?,
            );
        }
        let file = self.file.as_ref().expect("opened above");
        let end = self.target.min(self.len.saturating_add(available));
        // Sparse holes and compressed runs of zeros would leave no blocks
        // to release when the journal needs them.
        if self.len < end {
            let mut block = vec![0; (64 << 10).min((end - self.len) as usize)];
            crate::utils::fill_random(&mut block).map_err(io::Error::other)?;
            while self.len < end {
                let size = block.len().min((end - self.len) as usize);
                if let Err(error) = data::write_all_at(file, &block[..size], self.len) {
                    let _ = file.set_len(self.len);
                    return Err(error);
                }
                self.len += size as u64;
            }
        }
        if self.len < self.target {
            return Err(io::ErrorKind::StorageFull.into());
        }
        file.sync_all()
    }
}

// The filesystem can charge extent metadata to the file. Credit no more
// than the bytes covered by the local ranges.
pub(in crate::s3) fn allocated(file: &File, present: u64) -> io::Result<u64> {
    Ok(disk_bytes(file)?.min(present))
}

#[cfg(unix)]
fn disk_bytes(file: &File) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(file.metadata()?.blocks().saturating_mul(512))
}

#[cfg(windows)]
fn disk_bytes(file: &File) -> io::Result<u64> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
    };

    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: file keeps the handle open and info has the requested type and size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&raw mut info).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.AllocationSize as u64)
}
