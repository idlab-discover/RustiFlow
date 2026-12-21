mod pending;

use std::{
    ffi::{c_char, c_int, c_void, CString},
    fs, io,
    path::Path,
    ptr::NonNull,
    sync::Arc,
    time::{Duration, Instant},
};

use super::clock::Clock;
use crate::packet_features::PacketFeatures;
use anyhow::{ensure, Context};
use pending::Pending;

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
    fn rf_open(name: *const c_char, count: u32, stride: u32, width: u32, depth: u32)
        -> *mut c_void;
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
    window_ns: u64,
}

// Strides are units of registered memory. A single frame can span many.
fn striding(value: &str) -> anyhow::Result<(u32, u32)> {
    let (depth, width) = value
        .split_once('x')
        .context("expected RUSTIFLOW_VERBS_STRIDING=countxbytes")?;
    let depth = depth.parse::<u32>().context("invalid stride count")?;
    let width = width.parse::<u32>().context("invalid stride width")?;
    let maximum = match width {
        64 => 2_097_152,
        256 => 1_048_576,
        _ => anyhow::bail!("expected 64 or 256 bytes per stride"),
    };
    ensure!(
        (32_768..=maximum).contains(&depth) && depth.is_power_of_two(),
        "stride count must be a power of two between 32768 and {maximum}"
    );
    Ok((width, depth))
}

pub(super) fn open(interface: &str, count: usize) -> anyhow::Result<(Receiver, Vec<Queue>)> {
    ensure!(
        (1..=32).contains(&count),
        "verbs requires --threads between 1 and 32"
    );
    ensure!(
        !interface.contains('/') && !matches!(interface, "" | "." | ".."),
        "unknown interface"
    );
    let window_ns = match std::env::var("RUSTIFLOW_VERBS_REORDER_NS") {
        Ok(value) => value
            .parse::<u64>()
            .context("invalid RUSTIFLOW_VERBS_REORDER_NS")?,
        Err(std::env::VarError::NotPresent) => 0,
        Err(error) => return Err(error.into()),
    };
    ensure!(
        window_ns <= 1_000_000,
        "receive ordering window exceeds 1 ms"
    );
    let (width, depth) = match std::env::var("RUSTIFLOW_VERBS_STRIDING") {
        Ok(value) => striding(&value)?,
        Err(std::env::VarError::NotPresent) => (0, 0),
        Err(error) => return Err(error.into()),
    };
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
    let raw = unsafe { rf_open(name.as_ptr(), count as u32, stride, width, depth) };
    let device = Arc::new(Device(
        NonNull::new(raw)
            .ok_or_else(io::Error::last_os_error)
            .context("opening hardware receive queues")?,
    ));
    if width != 0 {
        log::info!("Verbs striding queues={count} strides={depth} bytes={width}");
    }
    let queues = (0..count as u32)
        .map(|index| Queue {
            device: device.clone(),
            index,
            clock: clock.clone(),
            window_ns,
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
    // Construct the buffer on its owner thread. Pending descriptors borrow
    // registered memory and never cross a thread boundary.
    pub(super) fn into_poller(self) -> Poller {
        Poller {
            pending: Pending::new(self.window_ns),
            queue: self,
        }
    }
}

pub(super) struct Poller {
    queue: Queue,
    pending: Pending,
}

impl Poller {
    pub(super) fn event_clock_us(&self) -> anyhow::Result<i64> {
        Ok(self.now_us()? + self.queue.clock.offset_us)
    }

    pub(super) fn now_us(&self) -> anyhow::Result<i64> {
        self.queue.clock.now_us()
    }

    pub(super) fn poll(&mut self, packets: &mut Vec<PacketFeatures>) -> anyhow::Result<usize> {
        let rx = self.queue.device.0.as_ptr();
        let index = self.queue.index;
        let pending = &mut self.pending;
        let mut idle = None;
        loop {
            let slots = pending.spare();
            // SAFETY: this worker owns the queue. At least BATCH slots
            // remain for the shim beyond all unconsumed completions.
            let n = unsafe { rf_poll(rx, index, slots.as_mut_ptr(), BATCH as c_int) };
            if n < 0 {
                check(n).context("polling receive queue")?;
            }
            if n == 0 {
                if pending.is_empty() {
                    return Ok(0);
                }
                // On an idle link there is no newer packet to move the
                // watermark. Flush after a full quiet window, also on drain.
                if idle.get_or_insert_with(Instant::now).elapsed()
                    < Duration::from_nanos(self.queue.window_ns)
                {
                    std::hint::spin_loop();
                    continue;
                }
            } else {
                idle = None;
            }
            let output = pending.ready(n as usize);
            let ready = output.len();
            if ready != 0 {
                for f in output {
                    // SAFETY: checked completions own initialized registered
                    // bytes until they are reposted below. Sorting moves only
                    // descriptors and never repeats or drops a slot.
                    let bytes = unsafe { std::slice::from_raw_parts(f.bytes, f.len as usize) };
                    if let Some(packet) = crate::pcap::decode_frame(
                        bytes,
                        (f.ns / 1000) as i64 + self.queue.clock.offset_us,
                        false,
                    ) {
                        packets.push(packet);
                    }
                }
                // SAFETY: no packet holds a reference to a completed slot.
                check(unsafe { rf_repost(rx, index, output.as_ptr(), ready as c_int) })
                    .context("reposting receive buffers")?;
            }
            pending.advance(n as usize, ready);
            if ready != 0 {
                return Ok(ready);
            }
        }
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        let stats = &self.pending;
        if self.queue.window_ns != 0 {
            log::info!(
                "Verbs ordering queue={} window_ns={} late={} forced={} remaining={}",
                self.queue.index,
                self.queue.window_ns,
                stats.late,
                stats.forced,
                stats.len()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_whole_power_of_two_striding_queues() {
        for value in [
            "",
            "65536",
            "16x256",
            "65535x64",
            "65536x128",
            "2097152x256",
            "4194304x64",
            "32768x",
            "70000x64",
        ] {
            assert!(super::striding(value).is_err(), "{value}");
        }
        assert_eq!(super::striding("32768x64").unwrap(), (64, 32768));
        assert_eq!(super::striding("1048576x256").unwrap(), (256, 1048576));
        assert_eq!(super::striding("2097152x64").unwrap(), (64, 2097152));
    }

    #[test]
    fn rejects_invalid_queue_counts_before_opening_hardware() {
        for count in [0, 33, 64, usize::MAX] {
            let Err(error) = open("lo", count) else {
                panic!("unexpected receiver");
            };
            assert!(error.to_string().contains("--threads"));
        }
    }

    #[test]
    fn rejects_paths_in_place_of_interface_names() {
        for (name, count) in [("/tmp", 1), ("a/b", 3), (".", 12), ("..", 28), ("", 32)] {
            let Err(error) = open(name, count) else {
                panic!("unexpected receiver");
            };
            assert_eq!(error.to_string(), "unknown interface");
        }
    }
}
