//! The memory under a TCP flow's buffers: its two rings and the two pipes
//! between its application and the stack.
//!
//! From [`MAPPED_FROM`] bytes up it is, on unix, a private mapping of its own
//! and not a block of the allocator's. A page of it costs nothing until a
//! byte is written there, whichever block the allocator would have handed
//! out, and every page leaves the process the moment the mapping goes. An
//! allocator keeps a freed block of such a size for whoever asks next: on
//! macOS eight freed rings of 1 MiB were gone from the process's footprint
//! fifteen seconds later in one run and still there after thirty in the
//! next. Less than that is a block of the allocator's, which a mapping would
//! round up to a page.

use std::ptr::NonNull;

/// The smallest memory that is a mapping: a page where pages are largest.
const MAPPED_FROM: usize = 16 * 1024;

/// `len` bytes, zero when new.
pub(crate) struct RingMemory {
    start: NonNull<u8>,
    len: usize,
    /// Whether `start` is a mapping; otherwise it is a boxed slice.
    #[cfg(unix)]
    mapped: bool,
}

// SAFETY: the memory has one owner and belongs to no thread.
unsafe impl Send for RingMemory {}

impl RingMemory {
    pub(crate) fn new(len: usize) -> Self {
        assert!(len != 0, "a ring has room");
        #[cfg(unix)]
        if len >= MAPPED_FROM {
            // SAFETY: a private anonymous mapping where the kernel finds room
            // touches nothing the process has.
            let start = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if start != libc::MAP_FAILED {
                if let Some(start) = NonNull::new(start.cast::<u8>()) {
                    return Self {
                        start,
                        len,
                        mapped: true,
                    };
                }
            }
        }
        let boxed = vec![0; len].into_boxed_slice();
        Self {
            start: NonNull::from(Box::leak(boxed)).cast::<u8>(),
            len,
            #[cfg(unix)]
            mapped: false,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `start` is `len` initialised bytes for as long as `self`
        // lives, and `self` is borrowed alone; a slice `lend` gave is, by its
        // contract, not in use meanwhile.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), self.len) }
    }

    /// Gives the pages back to the system and keeps the address space: the
    /// bytes are zero again, and a page costs nothing until it is next
    /// written. Memory that is not a mapping stays as it is, and so does all
    /// of it when the system refuses.
    ///
    /// # Safety
    ///
    /// Whoever holds a slice `lend` gave must not count on what is in it.
    pub(crate) unsafe fn discard(&mut self) {
        #[cfg(unix)]
        if self.mapped {
            // On Linux this frees the pages of a private anonymous mapping at
            // once, and a refusal leaves the mapping whole.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // SAFETY: the range is the mapping `new` made; the caller answers
            // for its contents.
            unsafe {
                libc::madvise(self.start.as_ptr().cast(), self.len, libc::MADV_DONTNEED)
            };
            // Elsewhere the advice may leave the pages charged to the process
            // until memory is short, so new pages take their place.
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            // SAFETY: the range is the mapping `new` made and nothing else;
            // the new one has the same address, length and protection. The
            // caller answers for its contents.
            unsafe {
                libc::mmap(
                    self.start.as_ptr().cast(),
                    self.len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
        }
    }

    /// The memory as the storage a socket's buffer is given.
    ///
    /// # Safety
    ///
    /// The slice outlives nothing: whoever is given it must have let go of
    /// it before `self` is dropped, and the memory may not be reached any
    /// other way while the slice is in use.
    pub(crate) unsafe fn lend(&mut self) -> &'static mut [u8] {
        // SAFETY: `start` is `len` initialised bytes for as long as `self`
        // lives; the caller answers for the rest.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), self.len) }
    }
}

impl Drop for RingMemory {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.mapped {
            // SAFETY: the whole of the mapping `new` made, which nothing
            // refers to any more. It cannot fail for such a range.
            unsafe { libc::munmap(self.start.as_ptr().cast(), self.len) };
            return;
        }
        let boxed = std::ptr::slice_from_raw_parts_mut(self.start.as_ptr(), self.len);
        // SAFETY: the boxed slice `new` leaked, of this length.
        drop(unsafe { Box::from_raw(boxed) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_is_zero_when_new_and_keeps_what_is_written() {
        for len in [1, 4096, MAPPED_FROM - 1, MAPPED_FROM, 200_000, 1024 * 1024] {
            let mut memory = RingMemory::new(len);
            assert_eq!(memory.len(), len);
            #[cfg(unix)]
            assert_eq!(memory.mapped, len >= MAPPED_FROM);
            let bytes = memory.as_mut_slice();
            assert_eq!(bytes.len(), len);
            assert!(bytes.iter().all(|byte| *byte == 0));
            bytes.fill(0x5a);
            // SAFETY: the one slice of this memory in use, dropped before it.
            let lent = unsafe { memory.lend() };
            assert!(lent.iter().all(|byte| *byte == 0x5a));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_discarded_mapping_is_zero_and_can_be_written_again() {
        for len in [MAPPED_FROM, 200_000, 1024 * 1024] {
            let mut memory = RingMemory::new(len);
            for _ in 0..2 {
                memory.as_mut_slice().fill(0x5a);
                // SAFETY: no slice of this memory is in use.
                unsafe { memory.discard() };
                assert_eq!(memory.len(), len);
                assert!(memory.as_mut_slice().iter().all(|byte| *byte == 0));
            }
        }
    }
}
