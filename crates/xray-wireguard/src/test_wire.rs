//! A smoltcp device for the far end of a stack's packets in tests: what
//! arrived waits in `rx`, what the interface sends collects in `tx`.
use bytes::Bytes;
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use std::collections::VecDeque;

#[derive(Default)]
pub(crate) struct Wire {
    pub(crate) rx: VecDeque<Bytes>,
    pub(crate) tx: Vec<Bytes>,
}
pub(crate) struct WireRx(Bytes);
pub(crate) struct WireTx<'a>(&'a mut Vec<Bytes>);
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
        caps.max_transmission_unit = 1280;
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
        let mut bytes = bytes::BytesMut::zeroed(len);
        let result = f(&mut bytes);
        self.0.push(bytes.freeze());
        result
    }
}
