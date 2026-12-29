//! What the tests of the process's memory share: the figure they measure and
//! the device of the far ends they talk to.

use bytes::{Bytes, BytesMut};
use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    time::Instant,
};
use std::collections::VecDeque;

/// The memory the system charges this process for, in bytes.
#[cfg(target_os = "macos")]
pub fn charged_memory() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v4>::uninit();
    // SAFETY: the buffer is a writable `rusage_info_v4`, which is what the V4
    // flavor fills, and it is read only once the call has succeeded.
    let filled = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            info.as_mut_ptr().cast::<libc::rusage_info_t>(),
        )
    } == 0;
    // SAFETY: the call filled it.
    filled.then(|| unsafe { info.assume_init() }.ri_phys_footprint)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn charged_memory() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib * 1024)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
pub fn charged_memory() -> Option<u64> {
    None
}

/// A far end's device: what arrived waits in `rx`, what it sends in `tx`.
pub struct Wire {
    pub rx: VecDeque<Bytes>,
    pub tx: VecDeque<Bytes>,
    mtu: u16,
}
impl Wire {
    pub fn new(mtu: u16) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        }
    }
}
pub struct WireRx(Bytes);
pub struct WireTx<'a>(&'a mut VecDeque<Bytes>);
impl Device for Wire {
    type RxToken<'a> = WireRx;
    type TxToken<'a> = WireTx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((WireRx(packet), WireTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        Some(WireTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = usize::from(self.mtu);
        caps
    }
}
impl RxToken for WireRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for WireTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = BytesMut::zeroed(len);
        let result = f(&mut bytes);
        self.0.push_back(bytes.freeze());
        result
    }
}
