//! Double-buffered atomic seqlock SHM slot with volatile copy-out (`design/apps.md` §4).
//!
//! Raw `PROT_READ` `&[u8]` references to shared memory cause Rust aliasing UB and macOS `SIGBUS`
//! faults on concurrent truncation. All mapped reads and writes go through volatile byte loops
//! and verify backing `fstat` length before and after every copy-out.

use crate::PtySysError;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

/// Canonical magic word stored at offset 0 of a [`DirectSurfaceSlot`] header (`"SRXS"` LE).
pub const SHM_MAGIC: u32 = u32::from_le_bytes(*b"SRXS");
/// Format version for [`DirectSurfaceSlot`] headers.
pub const SHM_VERSION: u32 = 1;
/// Fixed header size in bytes (aligned to 8 bytes).
pub const SHM_HEADER_BYTES: usize = 64;
/// Maximum payload bytes accepted for one slot (`32 MiB`).
pub const MAX_SHM_SLOT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum seqlock retry attempts before returning contention error.
pub const MAX_SEQLOCK_RETRIES: usize = 8;

const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 4;
const OFF_ACTIVE_SLOT: usize = 8;
const OFF_SLOT_CAPACITY: usize = 12;
const OFF_SLOT0_GEN: usize = 16;
const OFF_SLOT1_GEN: usize = 24;
const OFF_SLOT0_LEN: usize = 32;
const OFF_SLOT1_LEN: usize = 36;

/// Reusable owned frame buffer filled by [`DirectSurfaceSlot::copy_frame_into`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBuf {
    data: Vec<u8>,
    max_bytes: usize,
    generation: u64,
}

impl FrameBuf {
    /// Creates an empty owned frame buffer capped at `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            data: Vec::new(),
            max_bytes,
            generation: 0,
        }
    }

    /// Returns the copied frame bytes from the last successful read.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Returns the even seqlock generation counter of the last successful read.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Clears the copied bytes and resets generation to zero.
    pub fn clear(&mut self) {
        self.data.clear();
        self.generation = 0;
    }
}

struct InMemoryBacking {
    active_slot: AtomicU32,
    slot_capacity: usize,
    slot_gens: [AtomicU64; 2],
    slot_lens: [AtomicU32; 2],
    slots: [Box<[AtomicU8]>; 2],
}

impl InMemoryBacking {
    fn new(slot_capacity: usize) -> Result<Self, PtySysError> {
        validate_slot_capacity(slot_capacity)?;
        let make_slot = || -> Box<[AtomicU8]> {
            let mut v = Vec::with_capacity(slot_capacity);
            v.resize_with(slot_capacity, || AtomicU8::new(0));
            v.into_boxed_slice()
        };
        Ok(Self {
            active_slot: AtomicU32::new(0),
            slot_capacity,
            slot_gens: [AtomicU64::new(0), AtomicU64::new(0)],
            slot_lens: [AtomicU32::new(0), AtomicU32::new(0)],
            slots: [make_slot(), make_slot()],
        })
    }

    fn publish(&self, frame_bytes: &[u8]) -> Result<u64, PtySysError> {
        if frame_bytes.len() > self.slot_capacity {
            return Err(PtySysError::Io(format!(
                "frame size {} exceeds SHM slot capacity {}",
                frame_bytes.len(),
                self.slot_capacity
            )));
        }
        let next_idx = usize::from(self.active_slot.load(Ordering::Acquire) == 0);
        let gen_atom = &self.slot_gens[next_idx];
        let odd = gen_atom.load(Ordering::Acquire).wrapping_add(1) | 1;
        gen_atom.store(odd, Ordering::Release);
        let slot = &self.slots[next_idx];
        for (dst, &byte) in slot.iter().zip(frame_bytes.iter()) {
            dst.store(byte, Ordering::Relaxed);
        }
        let len_u32 = u32::try_from(frame_bytes.len())
            .map_err(|_| PtySysError::Io("frame length exceeds u32".to_owned()))?;
        self.slot_lens[next_idx].store(len_u32, Ordering::Release);
        let even = odd.wrapping_add(1);
        gen_atom.store(even, Ordering::Release);
        self.active_slot.store(next_idx as u32, Ordering::Release);
        Ok(even)
    }

    fn copy_into(&self, dst: &mut FrameBuf) -> Result<u64, PtySysError> {
        for _ in 0..MAX_SEQLOCK_RETRIES {
            let idx = (self.active_slot.load(Ordering::Acquire) & 1) as usize;
            let gen_atom = &self.slot_gens[idx];
            let g1 = gen_atom.load(Ordering::Acquire);
            if g1 & 1 != 0 {
                continue;
            }
            let len = self.slot_lens[idx].load(Ordering::Acquire) as usize;
            if len > self.slot_capacity {
                return Err(PtySysError::Io(
                    "SHM slot length exceeds capacity".to_owned(),
                ));
            }
            if len > dst.max_bytes {
                return Err(PtySysError::Io(format!(
                    "SHM frame length {len} exceeds FrameBuf cap {}",
                    dst.max_bytes
                )));
            }
            dst.data.resize(len, 0);
            let slot = &self.slots[idx];
            for (out, src) in dst.data.iter_mut().zip(slot.iter().take(len)) {
                *out = src.load(Ordering::Relaxed);
            }
            let g2 = gen_atom.load(Ordering::Acquire);
            if g1 == g2 && (g2 & 1 == 0) {
                dst.generation = g2;
                return Ok(g2);
            }
        }
        dst.data.clear();
        Err(PtySysError::Io(
            "SHM seqlock retry budget exceeded".to_owned(),
        ))
    }
}

#[cfg(unix)]
mod unix_mmap {
    use super::*;
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::ptr;

    pub struct MmapBacking {
        ptr: *mut u8,
        map_len: usize,
        slot_capacity: usize,
        writable: bool,
        file: File,
    }

    // SAFETY: All reads and writes go through atomic header fields and volatile byte loops
    // coordinated by the double-buffered seqlock generation counters.
    #[allow(unsafe_code)]
    unsafe impl Send for MmapBacking {}
    // SAFETY: See `Send` invariant above; concurrent access never creates `&[u8]`/`&mut [u8]`
    // references over the mapped region.
    #[allow(unsafe_code)]
    unsafe impl Sync for MmapBacking {}

    impl Drop for MmapBacking {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` and `self.map_len` come from a successful `libc::mmap` call and
            // are unmapped exactly once when `MmapBacking` drops.
            #[allow(unsafe_code)]
            unsafe {
                let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.map_len);
            }
        }
    }

    fn verify_regular_file_len(file: &File, min_len: usize) -> Result<(), PtySysError> {
        let mut st: libc::stat = {
            // SAFETY: `libc::stat` is a plain C struct where all-zero bytes are valid.
            #[allow(unsafe_code)]
            unsafe {
                std::mem::zeroed()
            }
        };
        let rc = {
            // SAFETY: `file.as_raw_fd()` is open for the duration of this call and `&mut st` is valid.
            #[allow(unsafe_code)]
            unsafe {
                libc::fstat(file.as_raw_fd(), &mut st)
            }
        };
        if rc != 0 {
            return Err(PtySysError::Io("fstat on SHM file failed".to_owned()));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(PtySysError::SymlinkRejected(
                "SHM backing descriptor is not a regular file".to_owned(),
            ));
        }
        let actual_len = u64::try_from(st.st_size)
            .map_err(|_| PtySysError::Io("negative SHM file size".to_owned()))?;
        if actual_len < min_len as u64 {
            return Err(PtySysError::Io(format!(
                "SHM backing file truncated: {actual_len} < {min_len}"
            )));
        }
        Ok(())
    }

    impl MmapBacking {
        pub fn open(file: File, slot_capacity: usize, writable: bool) -> Result<Self, PtySysError> {
            validate_slot_capacity(slot_capacity)?;
            let map_len = total_region_bytes(slot_capacity)?;
            verify_regular_file_len(&file, map_len)?;
            let prot = if writable {
                libc::PROT_READ | libc::PROT_WRITE
            } else {
                libc::PROT_READ
            };
            let mapped = {
                // SAFETY: `file` is a verified regular file with length >= `map_len`, and `prot`
                // matches `writable`. The returned mapping is checked against `MAP_FAILED`.
                #[allow(unsafe_code)]
                unsafe {
                    libc::mmap(
                        ptr::null_mut(),
                        map_len,
                        prot,
                        libc::MAP_SHARED,
                        file.as_raw_fd(),
                        0,
                    )
                }
            };
            if mapped == libc::MAP_FAILED || mapped.is_null() {
                return Err(PtySysError::Io("mmap for SHM slot failed".to_owned()));
            }
            let backing = Self {
                ptr: mapped.cast::<u8>(),
                map_len,
                slot_capacity,
                writable,
                file,
            };
            if writable {
                backing.init_header()?;
            } else {
                backing.validate_header()?;
            }
            Ok(backing)
        }

        fn init_header(&self) -> Result<(), PtySysError> {
            verify_regular_file_len(&self.file, self.map_len)?;
            // SAFETY: `self.writable` is true and `self.map_len >= SHM_HEADER_BYTES`, so all
            // header offsets are aligned and within the mapped file.
            #[allow(unsafe_code)]
            unsafe {
                ptr::write_volatile(self.ptr.add(OFF_MAGIC).cast::<u32>(), SHM_MAGIC);
                ptr::write_volatile(self.ptr.add(OFF_VERSION).cast::<u32>(), SHM_VERSION);
                AtomicU32::from_ptr(self.ptr.add(OFF_ACTIVE_SLOT).cast::<u32>())
                    .store(0, Ordering::Release);
                ptr::write_volatile(
                    self.ptr.add(OFF_SLOT_CAPACITY).cast::<u32>(),
                    self.slot_capacity as u32,
                );
                AtomicU64::from_ptr(self.ptr.add(OFF_SLOT0_GEN).cast::<u64>())
                    .store(0, Ordering::Release);
                AtomicU64::from_ptr(self.ptr.add(OFF_SLOT1_GEN).cast::<u64>())
                    .store(0, Ordering::Release);
                AtomicU32::from_ptr(self.ptr.add(OFF_SLOT0_LEN).cast::<u32>())
                    .store(0, Ordering::Release);
                AtomicU32::from_ptr(self.ptr.add(OFF_SLOT1_LEN).cast::<u32>())
                    .store(0, Ordering::Release);
            }
            Ok(())
        }

        fn validate_header(&self) -> Result<(), PtySysError> {
            verify_regular_file_len(&self.file, self.map_len)?;
            let (magic, version, cap) = {
                // SAFETY: `self.map_len >= SHM_HEADER_BYTES`, so reading aligned header scalars via
                // `read_volatile` stays within bounds without forming a slice reference.
                #[allow(unsafe_code)]
                unsafe {
                    (
                        ptr::read_volatile(self.ptr.add(OFF_MAGIC).cast::<u32>()),
                        ptr::read_volatile(self.ptr.add(OFF_VERSION).cast::<u32>()),
                        ptr::read_volatile(self.ptr.add(OFF_SLOT_CAPACITY).cast::<u32>()),
                    )
                }
            };
            if magic != SHM_MAGIC {
                return Err(PtySysError::Io(format!("invalid SHM magic: {magic:#010x}")));
            }
            if version != SHM_VERSION {
                return Err(PtySysError::Io(format!(
                    "unsupported SHM version: {version}"
                )));
            }
            if cap as usize != self.slot_capacity {
                return Err(PtySysError::Io(format!(
                    "SHM slot capacity mismatch: {cap} != {}",
                    self.slot_capacity
                )));
            }
            Ok(())
        }

        fn slot_offset(&self, idx: usize) -> usize {
            SHM_HEADER_BYTES + idx.saturating_mul(self.slot_capacity)
        }

        pub fn publish(&self, frame_bytes: &[u8]) -> Result<u64, PtySysError> {
            if !self.writable {
                return Err(PtySysError::Io("SHM slot opened read-only".to_owned()));
            }
            if frame_bytes.len() > self.slot_capacity {
                return Err(PtySysError::Io(format!(
                    "frame size {} exceeds SHM slot capacity {}",
                    frame_bytes.len(),
                    self.slot_capacity
                )));
            }
            verify_regular_file_len(&self.file, self.map_len)?;
            let active_off = OFF_ACTIVE_SLOT;
            let cur_active = {
                // SAFETY: `self.map_len >= SHM_HEADER_BYTES`, `OFF_ACTIVE_SLOT` is 4-byte aligned.
                #[allow(unsafe_code)]
                unsafe {
                    AtomicU32::from_ptr(self.ptr.add(active_off).cast::<u32>())
                        .load(Ordering::Acquire)
                }
            };
            let next_idx = usize::from(cur_active == 0);
            let gen_off = if next_idx == 0 {
                OFF_SLOT0_GEN
            } else {
                OFF_SLOT1_GEN
            };
            let len_off = if next_idx == 0 {
                OFF_SLOT0_LEN
            } else {
                OFF_SLOT1_LEN
            };
            let data_off = self.slot_offset(next_idx);
            let len_u32 = u32::try_from(frame_bytes.len())
                .map_err(|_| PtySysError::Io("frame length exceeds u32".to_owned()))?;
            let even = {
                // SAFETY: `gen_off`, `len_off`, and `data_off..data_off + frame_bytes.len()` are
                // strictly inside `self.map_len` (verified by `verify_regular_file_len` above).
                #[allow(unsafe_code)]
                unsafe {
                    let gen_atom = AtomicU64::from_ptr(self.ptr.add(gen_off).cast::<u64>());
                    let odd = gen_atom.load(Ordering::Acquire).wrapping_add(1) | 1;
                    gen_atom.store(odd, Ordering::Release);
                    let slot_ptr = self.ptr.add(data_off);
                    for (i, &b) in frame_bytes.iter().enumerate() {
                        ptr::write_volatile(slot_ptr.add(i), b);
                    }
                    AtomicU32::from_ptr(self.ptr.add(len_off).cast::<u32>())
                        .store(len_u32, Ordering::Release);
                    let even = odd.wrapping_add(1);
                    gen_atom.store(even, Ordering::Release);
                    AtomicU32::from_ptr(self.ptr.add(active_off).cast::<u32>())
                        .store(next_idx as u32, Ordering::Release);
                    even
                }
            };
            verify_regular_file_len(&self.file, self.map_len)?;
            Ok(even)
        }

        pub fn copy_into(&self, dst: &mut FrameBuf) -> Result<u64, PtySysError> {
            self.validate_header()?;
            for _ in 0..MAX_SEQLOCK_RETRIES {
                verify_regular_file_len(&self.file, self.map_len)?;
                let idx = {
                    // SAFETY: `self.map_len >= SHM_HEADER_BYTES`, offsets are properly aligned.
                    #[allow(unsafe_code)]
                    unsafe {
                        (AtomicU32::from_ptr(self.ptr.add(OFF_ACTIVE_SLOT).cast::<u32>())
                            .load(Ordering::Acquire)
                            & 1) as usize
                    }
                };
                let gen_off = if idx == 0 {
                    OFF_SLOT0_GEN
                } else {
                    OFF_SLOT1_GEN
                };
                let len_off = if idx == 0 {
                    OFF_SLOT0_LEN
                } else {
                    OFF_SLOT1_LEN
                };
                let (g1, len) = {
                    // SAFETY: Aligned 64-bit and 32-bit atomic header reads inside `SHM_HEADER_BYTES`.
                    #[allow(unsafe_code)]
                    unsafe {
                        let g1 = AtomicU64::from_ptr(self.ptr.add(gen_off).cast::<u64>())
                            .load(Ordering::Acquire);
                        let len = AtomicU32::from_ptr(self.ptr.add(len_off).cast::<u32>())
                            .load(Ordering::Acquire) as usize;
                        (g1, len)
                    }
                };
                if g1 & 1 != 0 {
                    continue;
                }
                if len > self.slot_capacity {
                    return Err(PtySysError::Io(
                        "SHM slot length exceeds capacity".to_owned(),
                    ));
                }
                if len > dst.max_bytes {
                    return Err(PtySysError::Io(format!(
                        "SHM frame length {len} exceeds FrameBuf cap {}",
                        dst.max_bytes
                    )));
                }
                dst.data.resize(len, 0);
                let data_off = self.slot_offset(idx);
                // SAFETY: `verify_regular_file_len` confirmed `file_len >= map_len`, and
                // `data_off + len <= map_len`. Reads use `read_volatile` without forming `&[u8]`.
                #[allow(unsafe_code)]
                unsafe {
                    let slot_ptr = self.ptr.add(data_off);
                    for (i, out) in dst.data.iter_mut().enumerate() {
                        *out = ptr::read_volatile(slot_ptr.add(i));
                    }
                }
                verify_regular_file_len(&self.file, self.map_len)?;
                let g2 = {
                    // SAFETY: Aligned 64-bit atomic read of the slot generation counter.
                    #[allow(unsafe_code)]
                    unsafe {
                        AtomicU64::from_ptr(self.ptr.add(gen_off).cast::<u64>())
                            .load(Ordering::Acquire)
                    }
                };
                if g1 == g2 && (g2 & 1 == 0) {
                    dst.generation = g2;
                    return Ok(g2);
                }
            }
            dst.data.clear();
            Err(PtySysError::Io(
                "SHM seqlock retry budget exceeded".to_owned(),
            ))
        }
    }
}

enum SlotBacking {
    Memory(InMemoryBacking),
    #[cfg(unix)]
    UnixMmap(unix_mmap::MmapBacking),
}

/// Double-buffered atomic seqlock SHM slot supporting safe volatile copy-out into [`FrameBuf`].
pub struct DirectSurfaceSlot {
    slot_capacity: usize,
    backing: SlotBacking,
}

impl std::fmt::Debug for DirectSurfaceSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectSurfaceSlot")
            .field("slot_capacity", &self.slot_capacity)
            .finish()
    }
}

fn validate_slot_capacity(slot_capacity: usize) -> Result<(), PtySysError> {
    if slot_capacity == 0 || slot_capacity > MAX_SHM_SLOT_BYTES {
        return Err(PtySysError::Io(format!(
            "SHM slot capacity {slot_capacity} out of bounds (1..={MAX_SHM_SLOT_BYTES})"
        )));
    }
    Ok(())
}

/// Returns the total byte size required for a double-buffered region of `slot_capacity`.
pub fn total_region_bytes(slot_capacity: usize) -> Result<usize, PtySysError> {
    validate_slot_capacity(slot_capacity)?;
    SHM_HEADER_BYTES
        .checked_add(
            slot_capacity
                .checked_mul(2)
                .ok_or_else(|| PtySysError::Io("SHM double-buffer size overflow".to_owned()))?,
        )
        .ok_or_else(|| PtySysError::Io("SHM total region size overflow".to_owned()))
}

impl DirectSurfaceSlot {
    /// Creates an in-memory double-buffered slot using pure safe atomics (zero `unsafe`).
    pub fn new_in_memory(slot_capacity: usize) -> Result<Self, PtySysError> {
        let backing = InMemoryBacking::new(slot_capacity)?;
        Ok(Self {
            slot_capacity,
            backing: SlotBacking::Memory(backing),
        })
    }

    /// Maps a pre-sized regular Unix file as a double-buffered seqlock SHM region.
    #[cfg(unix)]
    pub fn open_unix_file(
        file: std::fs::File,
        slot_capacity: usize,
        writable: bool,
    ) -> Result<Self, PtySysError> {
        let backing = unix_mmap::MmapBacking::open(file, slot_capacity, writable)?;
        Ok(Self {
            slot_capacity,
            backing: SlotBacking::UnixMmap(backing),
        })
    }

    /// Returns the maximum payload capacity of each slot buffer.
    pub fn slot_capacity(&self) -> usize {
        self.slot_capacity
    }

    /// Publishes one frame into the inactive buffer and atomically flips `active_slot`.
    pub fn publish_frame(&self, frame_bytes: &[u8]) -> Result<u64, PtySysError> {
        match &self.backing {
            SlotBacking::Memory(mem) => mem.publish(frame_bytes),
            #[cfg(unix)]
            SlotBacking::UnixMmap(mm) => mm.publish(frame_bytes),
        }
    }

    /// Copies the latest consistent frame into `dst` using bounded seqlock retries.
    pub fn copy_frame_into(&self, dst: &mut FrameBuf) -> Result<u64, PtySysError> {
        match &self.backing {
            SlotBacking::Memory(mem) => mem.copy_into(dst),
            #[cfg(unix)]
            SlotBacking::UnixMmap(mm) => mm.copy_into(dst),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn in_memory_slot_roundtrips_and_enforces_bounds() -> Result<(), PtySysError> {
        assert!(DirectSurfaceSlot::new_in_memory(0).is_err());
        let slot = DirectSurfaceSlot::new_in_memory(64)?;
        let g1 = slot.publish_frame(b"hello frame 1")?;
        assert_eq!(g1 & 1, 0);
        let mut buf = FrameBuf::new(64);
        let got = slot.copy_frame_into(&mut buf)?;
        assert_eq!(got, g1);
        assert_eq!(buf.as_slice(), b"hello frame 1");

        let g2 = slot.publish_frame(b"second")?;
        assert_eq!(g2 & 1, 0);
        let got2 = slot.copy_frame_into(&mut buf)?;
        assert_eq!(got2, g2);
        assert_eq!(buf.as_slice(), b"second");

        assert!(slot.publish_frame(&[0u8; 65]).is_err());
        let mut small = FrameBuf::new(4);
        assert!(slot.copy_frame_into(&mut small).is_err());
        Ok(())
    }

    #[test]
    fn concurrent_writer_reader_sees_zero_torn_frames() -> Result<(), PtySysError> {
        let slot = Arc::new(DirectSurfaceSlot::new_in_memory(64)?);
        let _ = slot.publish_frame(&[0xAAu8; 32])?;
        let stop = Arc::new(AtomicBool::new(false));
        let writer_slot = Arc::clone(&slot);
        let writer_stop = Arc::clone(&stop);
        let writer = thread::spawn(move || {
            for i in 0u32..500 {
                let fill = if i & 1 == 0 { 0xAA } else { 0x55 };
                let _ = writer_slot.publish_frame(&[fill; 32]);
            }
            writer_stop.store(true, Ordering::Release);
        });
        let mut buf = FrameBuf::new(64);
        while !stop.load(Ordering::Acquire) {
            if slot.copy_frame_into(&mut buf).is_ok() {
                let s = buf.as_slice();
                assert_eq!(s.len(), 32);
                let first = s[0];
                assert!(first == 0xAA || first == 0x55);
                assert!(s.iter().all(|&b| b == first));
            }
        }
        let _ = writer.join();
        Ok(())
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "file-backed MAP_SHARED mmap is unsupported by Miri")]
    #[test]
    fn unix_mmap_slot_roundtrips_and_rejects_truncation() -> Result<(), PtySysError> {
        let cap = 128;
        let region = total_region_bytes(cap)?;
        let dir = std::env::temp_dir().join(format!("srx-pty-shm-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dir)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        file.set_len(region as u64)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        let reader_file = std::fs::OpenOptions::new()
            .read(true)
            .open(&dir)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        let writer = DirectSurfaceSlot::open_unix_file(file, cap, true)?;
        let reader = DirectSurfaceSlot::open_unix_file(reader_file, cap, false)?;
        let g = writer.publish_frame(b"mmap-seqlock-ok")?;
        let mut buf = FrameBuf::new(cap);
        assert_eq!(reader.copy_frame_into(&mut buf)?, g);
        assert_eq!(buf.as_slice(), b"mmap-seqlock-ok");

        // Truncate backing file and confirm reader fails cleanly without SIGBUS.
        let trunc = std::fs::OpenOptions::new()
            .write(true)
            .open(&dir)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        trunc
            .set_len(16)
            .map_err(|e| PtySysError::Io(e.to_string()))?;
        assert!(reader.copy_frame_into(&mut buf).is_err());
        let _ = std::fs::remove_file(&dir);
        Ok(())
    }
}
