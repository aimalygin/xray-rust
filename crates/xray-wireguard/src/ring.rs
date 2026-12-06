//! The memory under a TCP flow's rings.
//!
//! On unix it is a private mapping of its own and not a block of the
//! allocator's. A page of it costs nothing until a byte is written there,
//! whichever block the allocator would have handed out, and every page leaves
//! the process the moment the mapping goes. An allocator keeps a freed block
//! of this size for whoever asks next: on macOS eight freed rings of 1 MiB
//! were in one run gone from the footprint fifteen seconds later and in the
//! next still there after thirty.

use std::ptr::NonNull;

/// `len` bytes, zero when new.
pub(crate) struct RingMemory {
    start: NonNull<u8>,
    len: usize,
    /// Whether `start` is a mapping. Where none was to be had it is a boxed
    /// slice.
    #[cfg(unix)]
    mapped: bool,
}

// SAFETY: the memory has one owner and belongs to no thread.
unsafe impl Send for RingMemory {}

impl RingMemory {
    pub(crate) fn new(len: usize) -> Self {
        assert!(len != 0, "a ring has room");
        #[cfg(unix)]
        {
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

    /// The memory as the storage a socket's buffer is given.
    ///
    /// # Safety
    ///
    /// The slice outlives nothing: whoever is given it must have let go of
    /// it before `self` is dropped, and no second slice may be taken while
    /// the first is in use.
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
        for len in [1, 4096, 16 * 1024, 200_000, 1024 * 1024] {
            let mut memory = RingMemory::new(len);
            assert_eq!(memory.len(), len);
            // SAFETY: the one slice of this memory, dropped before it.
            let bytes = unsafe { memory.lend() };
            assert_eq!(bytes.len(), len);
            assert!(bytes.iter().all(|byte| *byte == 0));
            bytes.fill(0x5a);
            assert!(bytes.iter().all(|byte| *byte == 0x5a));
        }
    }
}
