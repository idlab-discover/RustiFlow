use aya_ebpf::{maps::RingBuf, programs::TcContext, EbpfContext};
use zerocopy::{FromBytes, IntoBytes};

/// Loads fixed-size wire headers from the packet. `FromBytes` limits loads to
/// layouts that accept every bit pattern; `IntoBytes` lets a copy helper fill
/// the header in place.
pub(crate) trait PacketContext: EbpfContext {
    fn load_header<T: FromBytes + IntoBytes + Copy>(&self, offset: usize) -> Result<T, ()>;
}

impl PacketContext for TcContext {
    #[inline(always)]
    fn load_header<T: FromBytes + IntoBytes + Copy>(&self, offset: usize) -> Result<T, ()> {
        // Most headers are in the linear part of the skb. Keep offsets small
        // for the verifier, falling back to the helper for fragmented buffers
        // and long IPv6 extension chains.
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

/// Reservations are aligned to eight bytes, even though ring records are
/// packed. Preserve the byte layout and let LLVM store whole words.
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
