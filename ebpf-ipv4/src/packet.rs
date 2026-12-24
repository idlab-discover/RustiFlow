use aya_ebpf::{maps::RingBuf, programs::TcContext, EbpfContext};
use zerocopy::{FromBytes, IntoBytes};

pub(crate) trait PacketContext: EbpfContext {
    fn load_header<T: FromBytes + IntoBytes + Copy>(&self, offset: usize) -> Result<T, ()>;
}

impl PacketContext for TcContext {
    #[inline(always)]
    fn load_header<T: FromBytes + IntoBytes + Copy>(&self, offset: usize) -> Result<T, ()> {
        // The verifier needs bounded offsets. Helpers handle nonlinear skbs.
        if offset <= 255 {
            let start = self.data() + offset;
            if start + size_of::<T>() <= self.data_end() {
                // SAFETY: the entire header is in bounds. FromBytes accepts
                // any bit pattern and packet data need not be aligned.
                return Ok(unsafe { core::ptr::read_unaligned(start as *const T) });
            }
        }
        self.load(offset).map_err(|_| ())
    }
}

/// Ring alignment permits word stores without changing packed records.
#[inline(always)]
pub(crate) fn submit_event<T: IntoBytes + 'static>(queue: &RingBuf, event: T) -> bool {
    #[repr(C, align(8))]
    struct Aligned<T>(T);
    const { assert!(size_of::<Aligned<T>>() == size_of::<T>()) };

    let Some(mut entry) = queue.reserve::<Aligned<T>>(0) else {
        return false;
    };
    entry.write(Aligned(event));
    entry.submit(0);
    true
}
