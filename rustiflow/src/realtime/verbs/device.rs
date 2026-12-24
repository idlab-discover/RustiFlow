mod pending;

use std::{
    ffi::{c_char, c_int, c_void, CString},
    fs, io,
    path::{Path, PathBuf},
    ptr::NonNull,
    sync::Arc,
    time::{Duration, Instant},
};

use super::{clock::Clock, rss, steering::Port};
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
    fn rf_rss_slots(rx: *const c_void) -> u32;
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

#[derive(serde::Serialize)]
pub(super) struct Layout {
    interface: String,
    pub(super) queues: usize,
    pub(super) rss_slots: u32,
    strides: u32,
    stride_bytes: u32,
    clock: String,
    offset_us: i64,
}

pub(super) struct Receiver {
    pub(super) layout: Layout,
    device: Arc<Device>,
    net: PathBuf,
    link: Link,
    counter: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
struct Link {
    index: u32,
    mtu: u32,
    mac: [u8; 6],
    changes: u64,
}

impl Link {
    fn read(net: &Path) -> anyhow::Result<Self> {
        let read = |file: &str| {
            fs::read_to_string(net.join(file))
                .with_context(|| format!("reading {file} on {}", net.display()))
        };
        ensure!(
            read("carrier")?.trim() == "1",
            "no carrier on {}",
            net.display()
        );
        let address = read("address")?;
        let mut mac = [0; 6];
        let mut bytes = address.trim().split(':');
        for byte in &mut mac {
            let part = bytes.next().context("missing MAC byte")?;
            ensure!(part.len() == 2, "expected Ethernet address");
            *byte = u8::from_str_radix(part, 16)?;
        }
        ensure!(bytes.next().is_none(), "expected Ethernet address");
        Ok(Self {
            index: read("ifindex")?.trim().parse()?,
            mtu: read("mtu")?.trim().parse()?,
            mac,
            changes: read("carrier_changes")?.trim().parse()?,
        })
    }
}

pub(super) struct Queue {
    device: Arc<Device>,
    index: u32,
    pub(super) clock: Arc<Clock>,
    pub(super) expected: Option<Arc<rss::Table>>,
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
    let info = crate::interfaces::lookup(interface)?;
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
    let name = info
        .rdma_port1
        .context("expected exactly one matching RDMA device on port 1")?;
    let port = net.join("device/infiniband").join(&name).join("ports/1");
    let counter = port.join("hw_counters/out_of_buffer");
    let name = CString::new(name)?;
    let clock_name = info.clock.context("expected one hardware clock")?;
    let clock = Arc::new(Clock::open(interface, &clock_name)?);
    let link = Link::read(&net)?;
    let mtu = link.mtu;
    ensure!(
        link.index == info.index && mtu == info.mtu,
        "interface changed during discovery"
    );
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
        log::info!(
            "Verbs striding queues={count} strides={depth} bytes={width} interface={interface}"
        );
    }
    let queues = (0..count as u32)
        .map(|index| Queue {
            device: device.clone(),
            index,
            clock: clock.clone(),
            expected: None,
            window_ns,
        })
        .collect();
    Ok((
        Receiver {
            layout: Layout {
                interface: interface.to_owned(),
                queues: count,
                // SAFETY: the live device owns this immutable indirection table.
                rss_slots: unsafe { rf_rss_slots(raw) },
                strides: depth,
                stride_bytes: width,
                clock: clock_name,
                offset_us: clock.offset_us,
            },
            device,
            net,
            link,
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
}

impl Port for Receiver {
    fn check(&self) -> anyhow::Result<()> {
        ensure!(
            Link::read(&self.net)? == self.link,
            "interface or carrier changed on {}",
            self.net.display()
        );
        Ok(())
    }

    fn attach(&mut self) -> anyhow::Result<()> {
        // SAFETY: only this controller registers the rule, mac has six bytes.
        check(unsafe { rf_attach(self.device.0.as_ptr(), self.link.mac.as_ptr()) })
            .context("installing hardware steering")
    }

    fn detach(&mut self) -> anyhow::Result<()> {
        // SAFETY: exclusive controller, queues and backing memory remain alive.
        check(unsafe { rf_detach(self.device.0.as_ptr()) }).context("removing hardware steering")
    }
}

impl Queue {
    pub(super) fn decode(
        &self,
        bytes: &[u8],
        timestamp_us: i64,
    ) -> anyhow::Result<Option<PacketFeatures>> {
        match &self.expected {
            Some(table) => table.decode(self.index, bytes, timestamp_us),
            None => Ok(crate::pcap::decode_frame(bytes, timestamp_us, false)),
        }
    }

    // Construct the buffer on its owner thread. Pending descriptors borrow
    // registered memory and never cross a thread boundary.
    pub(super) fn into_poller(self, worker: usize) -> Poller {
        Poller {
            worker,
            pending: Pending::new(self.window_ns),
            queue: self,
        }
    }
}

pub(super) struct Poller {
    worker: usize,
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
        self.poll_frames(|queue, bytes, ns| {
            if let Some(packet) = queue.decode(bytes, (ns / 1000) as i64 + queue.clock.offset_us)? {
                packets.push(packet);
            }
            Ok(())
        })
    }

    pub(super) fn poll_frames(
        &mut self,
        mut accept: impl FnMut(&Queue, &[u8], u64) -> anyhow::Result<()>,
    ) -> anyhow::Result<usize> {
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
                let result = output.iter().try_for_each(|f| {
                    // SAFETY: checked completions own initialized registered
                    // bytes until they are reposted below. Sorting moves only
                    // descriptors and never repeats or drops a slot.
                    let bytes = unsafe { std::slice::from_raw_parts(f.bytes, f.len as usize) };
                    accept(&self.queue, bytes, f.ns)
                });
                // SAFETY: no packet holds a reference to a completed slot.
                let repost =
                    check(unsafe { rf_repost(rx, index, output.as_ptr(), ready as c_int) });
                pending.advance(n as usize, ready);
                repost.context("reposting receive buffers")?;
                result?;
                return Ok(ready);
            }
            pending.advance(n as usize, 0);
        }
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        let stats = &self.pending;
        if self.queue.window_ns != 0 {
            log::info!(
                "Verbs ordering queue={} window_ns={} late={} forced={} remaining={}",
                self.worker,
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
    fn detects_link_flaps_without_waiting_for_a_completion() {
        let root = tempfile::tempdir().unwrap();
        let write = |key, value| fs::write(root.path().join(key), value).unwrap();
        for (key, value) in [
            ("ifindex", "7"),
            ("carrier", "1"),
            ("carrier_changes", "8"),
            ("mtu", "1500"),
            ("address", "02:00:00:00:00:ff"),
        ] {
            write(key, value);
        }
        let link = Link::read(root.path()).unwrap();
        assert_eq!(
            link,
            Link {
                index: 7,
                mtu: 1500,
                changes: 8,
                mac: [2, 0, 0, 0, 0, 255]
            }
        );
        write("carrier", "0");
        assert!(Link::read(root.path()).is_err());
        write("carrier", "1");
        write("carrier_changes", "10");
        assert_ne!(Link::read(root.path()).unwrap(), link);
        write("carrier_changes", "8");
        write("ifindex", "9");
        assert_ne!(Link::read(root.path()).unwrap(), link);
        write("address", "01:02");
        assert!(Link::read(root.path()).is_err());
    }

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
            assert_eq!(
                error.to_string(),
                format!("invalid network interface {name:?}")
            );
        }
    }
}
