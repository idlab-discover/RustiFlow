use std::{
    ffi::{c_char, c_int, c_void, CString},
    fs, io,
    path::Path,
    ptr::NonNull,
    sync::Arc,
};

use super::clock::Clock;
use crate::packet_features::PacketFeatures;
use anyhow::{ensure, Context};

pub(super) const BATCH: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Frame {
    bytes: *const u8,
    ns: u64,
    len: u32,
    slot: u32,
}

unsafe extern "C" {
    fn rf_open(name: *const c_char, count: u32, stride: u32) -> *mut c_void;
    fn rf_close(rx: *mut c_void);
    fn rf_attach(rx: *mut c_void, mac: *const u8) -> c_int;
    fn rf_detach(rx: *mut c_void) -> c_int;
    fn rf_poll(rx: *mut c_void, index: u32, out: *mut Frame, capacity: c_int) -> c_int;
    fn rf_repost(rx: *mut c_void, index: u32, out: *const Frame, count: c_int) -> c_int;
}

struct Device(NonNull<c_void>);

// SAFETY: libibverbs allows concurrent access to independent queues. Only
// the controller modifies steering. The last Arc closes the device.
unsafe impl Send for Device {}
// SAFETY: each queue index is handed out exactly once, with exclusive polling.
unsafe impl Sync for Device {}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: no queue or controller can still access this allocation.
        unsafe { rf_close(self.0.as_ptr()) };
    }
}

pub(super) struct Receiver {
    device: Arc<Device>,
    mac: [u8; 6],
    counter: std::path::PathBuf,
}

pub(super) struct Queue {
    device: Arc<Device>,
    index: u32,
    pub(super) clock: Arc<Clock>,
}

pub(super) fn open(interface: &str, count: usize) -> anyhow::Result<(Receiver, Vec<Queue>)> {
    ensure!(
        count.is_power_of_two() && count <= 32,
        "verbs requires --threads 1, 2, 4, 8, 16 or 32"
    );
    ensure!(
        !interface.contains('/') && !matches!(interface, "" | "." | ".."),
        "unknown interface"
    );
    let net = Path::new("/sys/class/net").join(interface);
    let clock = Arc::new(Clock::open(&net)?);
    let name = fs::read_dir(net.join("device/infiniband"))?
        .next()
        .context("missing verbs device")??
        .file_name();
    let port = net.join("device/infiniband").join(&name).join("ports/1");
    ensure!(
        fs::read_to_string(port.join("gid_attrs/ndevs/0"))?.trim() == interface,
        "verbs port 1 does not match {interface}"
    );
    let counter = port.join("hw_counters/out_of_buffer");
    let name = CString::new(name.as_encoded_bytes())?;
    let address = fs::read_to_string(net.join("address"))?;
    ensure!(
        address.trim().len() == 17 && address.trim().split(':').count() == 6,
        "expected Ethernet address"
    );
    let mut mac = [0; 6];
    for (dest, part) in mac.iter_mut().zip(address.trim().split(':')) {
        *dest = u8::from_str_radix(part, 16)?;
    }
    let mtu = fs::read_to_string(net.join("mtu"))?.trim().parse::<u32>()?;
    ensure!(mtu <= 16000, "unsupported MTU");
    let stride = (mtu + 18).next_multiple_of(256);
    // SAFETY: name is NUL terminated. The returned pointer is uniquely owned.
    let raw = unsafe { rf_open(name.as_ptr(), count as u32, stride) };
    let device = Arc::new(Device(
        NonNull::new(raw)
            .ok_or_else(io::Error::last_os_error)
            .context("opening hardware receive queues")?,
    ));
    let queues = (0..count as u32)
        .map(|index| Queue {
            device: device.clone(),
            index,
            clock: clock.clone(),
        })
        .collect();
    Ok((
        Receiver {
            device,
            mac,
            counter,
        },
        queues,
    ))
}

fn check(code: c_int) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.abs()))
    }
}

impl Receiver {
    pub(super) fn misses(&self) -> anyhow::Result<u64> {
        Ok(fs::read_to_string(&self.counter)
            .context("reading port out_of_buffer")?
            .trim()
            .parse()?)
    }

    pub(super) fn attach(&mut self) -> anyhow::Result<()> {
        // SAFETY: only this controller registers the rule, mac has six bytes.
        check(unsafe { rf_attach(self.device.0.as_ptr(), self.mac.as_ptr()) })
            .context("installing hardware steering")
    }

    pub(super) fn detach(&mut self) -> anyhow::Result<()> {
        // SAFETY: exclusive controller, queues and backing memory remain alive.
        check(unsafe { rf_detach(self.device.0.as_ptr()) }).context("removing hardware steering")
    }
}

impl Queue {
    pub(super) fn poll(&mut self, packets: &mut Vec<PacketFeatures>) -> anyhow::Result<usize> {
        let mut frames = [Frame::default(); BATCH];
        let rx = self.device.0.as_ptr();
        // SAFETY: this worker owns the queue. The shim writes at most BATCH records.
        let n = unsafe { rf_poll(rx, self.index, frames.as_mut_ptr(), BATCH as c_int) };
        if n <= 0 {
            check(n).context("polling receive queue")?;
            return Ok(0);
        }
        for f in &frames[..n as usize] {
            // SAFETY: successful completions own a checked, initialized range
            // inside a registered slot until the batch is reposted below.
            let bytes = unsafe { std::slice::from_raw_parts(f.bytes, f.len as usize) };
            if let Some(packet) =
                crate::pcap::decode_frame(bytes, (f.ns / 1000) as i64 + self.clock.offset_us, false)
            {
                packets.push(packet);
            }
        }
        // SAFETY: the decoder retained no references. Return exactly the slots
        // just completed on this queue, once each.
        check(unsafe { rf_repost(rx, self.index, frames.as_ptr(), n) })
            .context("reposting receive buffers")?;
        Ok(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_queue_counts_before_opening_hardware() {
        for count in [0, 3, 12, 64, usize::MAX] {
            let Err(error) = open("lo", count) else {
                panic!("unexpected receiver");
            };
            assert!(error.to_string().contains("--threads"));
        }
    }

    #[test]
    fn rejects_paths_in_place_of_interface_names() {
        for name in ["/tmp", "a/b", ".", "..", ""] {
            let Err(error) = open(name, 1) else {
                panic!("unexpected receiver");
            };
            assert_eq!(error.to_string(), "unknown interface");
        }
    }
}
