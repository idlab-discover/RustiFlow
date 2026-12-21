//! A single CUDA owner, with bounded FIFO lanes shared by pollers. A slot
//! always returns to its original lane, even when dropped on an exporter.
//! Requests for that slot cannot pass a prior read, reset or update.
use super::{samples, Intervals, Layout, Lengths, RelativeTimes, Sizes, Summaries};
use crate::flows::features::{
    bulk_stats::{BulkState, BulkStats},
    util::{FeatureStats, Moments},
};
use anyhow::{ensure, Context, Result};
use std::{
    borrow::{BorrowMut, Cow},
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{sync_channel, Receiver, SyncSender, TrySendError},
        Arc, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

mod driver;
use driver::Driver;

// 1,048,576 slots take 552 MiB of device state and 4 MiB per host
// slot-index table. Reject impossible requests before any of these allocations.
const MAX_SLOTS: u32 = 1 << 20;
const LANES: usize = 32;
const CAPACITY: usize = 4096;
const MAX_BATCH: usize = 4096;
const QUANTUM: usize = 256;
const MAX_WAIT: Duration = Duration::from_micros(250);
static BUS: OnceLock<Bus> = OnceLock::new();
static NEXT_LANE: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static PREFERRED: usize = NEXT_LANE.fetch_add(1, Ordering::Relaxed) % LANES;
}

#[repr(C)]
struct Fold {
    slot: u32,
    samples: [u32; 16],
    offset: u16,
    header: u8,
    count: u8,
    reset: u32,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Series {
    moments: Moments,
    total: f64,
    min: f64,
    max: f64,
    count: u64,
}

impl Series {
    fn unpack(self) -> FeatureStats {
        if self.count == 0 {
            return FeatureStats::new();
        }
        self.moments.summary(
            u32::try_from(self.count).expect("bulk count"),
            self.total,
            self.min,
            self.max,
        )
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Bulks {
    packets: Series,
    bytes: Series,
    duration: Series,
}

// Mirrors scripts/ethernet/experimental_gpu/folds/folds.h. No Rust enum,
// pointer, bool or compiler-selected layout crosses the FFI boundary.
#[derive(Default)]
#[repr(C)]
struct Summary {
    aggregate: Intervals,
    direction: [Intervals; 2],
    counts: [u32; 2],
    first: [u32; 2],
    last: [u32; 2],
    dir: [Sizes; 2],
    payload: Moments,
    first_length: u16,
    offset: u16,
    header: u8,
    varying: u8,
    reserved: u16,
    bulk: [Bulks; 2],
    open_bytes: u64,
    open_start: u32,
    open_last: u32,
    open_count: u32,
    open_forward: u32,
}

const _: () = {
    assert!(std::mem::size_of::<Fold>() == 76);
    assert!(std::mem::size_of::<Summary>() == 552);
    assert!(std::mem::offset_of!(Summary, bulk) == 240);
};

impl Summary {
    fn unpack(&self, start: i64) -> Summaries {
        let [fwd, bwd] = self.bulk;
        let completed = fwd.packets.count != 0 || bwd.packets.count != 0;
        let lengths = Lengths {
            layout: Layout {
                header: self.header,
                offset: self.offset,
            },
            first: self.first_length,
            varying: self.varying != 0,
            dir: self.dir.clone(),
            payload: self.payload,
        };
        Summaries {
            iat: RelativeTimes {
                aggregate: self.aggregate,
                direction: self.direction,
                counts: self.counts,
                first: self.first,
                last: self.last,
            },
            #[cfg(feature = "variable-biflow")]
            lengths: lengths.into(),
            #[cfg(not(feature = "variable-biflow"))]
            lengths,
            current: (self.open_count != 0).then(|| {
                BulkState::from_gpu(
                    self.open_forward != 0,
                    start + i64::from(self.open_start),
                    start + i64::from(self.open_last),
                    self.open_count,
                    self.open_bytes,
                )
            }),
            completed_bulks: completed.then(|| {
                Box::new(BulkStats {
                    current: None,
                    fwd_bulk_payload_size: fwd.bytes.unpack(),
                    fwd_bulk_packets: fwd.packets.unpack(),
                    fwd_bulk_duration: fwd.duration.unpack(),
                    bwd_bulk_payload_size: bwd.bytes.unpack(),
                    bwd_bulk_packets: bwd.packets.unpack(),
                    bwd_bulk_duration: bwd.duration.unpack(),
                })
            }),
        }
    }
}

// A failed device has no CPU mirror. Mark the whole command invalid before
// waking any reader. The output writers check after projection, before
// publishing, and realtime capture takes its ordinary detach path.
static FAILED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static FAILURE: tokio::sync::Notify = tokio::sync::Notify::const_new();

fn fail() {
    if !FAILED.swap(true, Ordering::AcqRel) {
        #[cfg(target_os = "linux")]
        FAILURE.notify_one();
    }
}

pub(crate) fn failed() -> bool {
    FAILED.load(Ordering::Acquire)
}

#[cfg(target_os = "linux")]
pub(crate) async fn failure() {
    if !failed() {
        FAILURE.notified().await;
    }
}

type Reply = Arc<OnceLock<Option<Summary>>>;

// The sender is unique even if many snapshots share the reply. Dropping
// a request anywhere, including in an abandoned lane, wakes all waiters.
struct Pending(Reply);

impl Drop for Pending {
    fn drop(&mut self) {
        if self.0.get().is_none() {
            fail();
            let _ = self.0.set(None);
        }
    }
}

enum Request {
    Apply(Fold),
    Read(u32, Pending),
}

struct Lane {
    tx: SyncSender<Request>,
    // Spend idle slots before recycling an ID with a queued read. FIFO
    // order within the lane still protects correctness at full capacity.
    free: Mutex<VecDeque<u32>>,
}

struct Bus {
    lanes: Vec<Lane>,
    stopping: AtomicBool,
    full: AtomicUsize,
    exhausted: AtomicUsize,
}

impl Bus {
    fn send(&self, slot: u32, request: Request) {
        let tx = &self.lanes[slot as usize % LANES].tx;
        match tx.try_send(request) {
            Ok(()) => {}
            Err(TrySendError::Full(request)) => {
                self.full.fetch_add(1, Ordering::Relaxed);
                if tx.send(request).is_err() {
                    fail();
                }
            }
            Err(TrySendError::Disconnected(_)) => fail(),
        }
    }

    fn acquire(&self) -> Option<Lease> {
        let first = PREFERRED.with(|&i| i);
        for i in 0..LANES {
            if let Some(slot) = self.lanes[(first + i) % LANES]
                .free
                .lock()
                .unwrap()
                .pop_front()
            {
                return Some(Lease {
                    slot,
                    #[cfg(feature = "variable-biflow")]
                    forwards: 0,
                });
            }
        }
        self.exhausted.fetch_add(1, Ordering::Relaxed);
        None
    }
}

struct Lease {
    slot: u32,
    // Prefix direction count for promotions, never submitted to CUDA.
    #[cfg(feature = "variable-biflow")]
    forwards: u32,
}

impl Drop for Lease {
    fn drop(&mut self) {
        BUS.get().unwrap().lanes[self.slot as usize % LANES]
            .free
            .lock()
            .unwrap()
            .push_back(self.slot);
    }
}

impl Lease {
    fn read(&self) -> Reply {
        let reply = Reply::default();
        BUS.get().unwrap().send(
            self.slot,
            Request::Read(self.slot, Pending(Arc::clone(&reply))),
        );
        reply
    }
}

/// The dense layout keeps a CPU summary in its cold block. The ordinary
/// deferred layout allocates a boxed CPU summary only when needed. A slot
/// replaces that storage until a general measurement needs CPU ownership.
#[derive(Default)]
pub(in crate::flows) struct Storage<T>(Residence<T>);

#[derive(Default)]
enum Residence<T> {
    #[default]
    Empty,
    Cpu(T),
    Active(Lease),
    Snapshot(Reply),
    Closed(Reply, i64),
}

impl<T: Clone> Clone for Storage<T> {
    fn clone(&self) -> Self {
        Self(match &self.0 {
            Residence::Empty => Residence::Empty,
            Residence::Cpu(out) => Residence::Cpu(out.clone()),
            Residence::Active(slot) => Residence::Snapshot(slot.read()),
            Residence::Snapshot(reply) => Residence::Snapshot(Arc::clone(reply)),
            Residence::Closed(reply, ts) => Residence::Closed(Arc::clone(reply), *ts),
        })
    }
}

impl<T: BorrowMut<Summaries> + From<Summaries>> Storage<T> {
    // All samples fit the library's fixed 16-word batch. Dense folds
    // append the ninth sample directly from the current packet.
    pub(super) fn submit(&mut self, layout: Layout, prior: &[u32], next: Option<u32>) -> bool {
        let Some(bus) = BUS.get() else {
            return false;
        };
        let reset = matches!(self.0, Residence::Empty);
        if reset {
            let Some(slot) = bus.acquire() else {
                return false;
            };
            self.0 = Residence::Active(slot);
        }
        let Residence::Active(lease) = &mut self.0 else {
            return false;
        };
        let mut samples = [0; 16];
        samples[..prior.len()].copy_from_slice(prior);
        if let Some(sample) = next {
            samples[prior.len()] = sample;
        }
        let count = prior.len() as u8 + u8::from(next.is_some());
        #[cfg(feature = "variable-biflow")]
        {
            lease.forwards += samples::forwards(&samples[..usize::from(count)]);
        }
        bus.send(
            lease.slot,
            Request::Apply(Fold {
                slot: lease.slot,
                samples,
                count,
                header: layout.header,
                offset: layout.offset,
                reset: u32::from(reset),
            }),
        );
        true
    }

    #[cfg(feature = "variable-biflow")]
    pub(super) fn direction_counts(&self, submitted: u32) -> [u32; 2] {
        match &self.0 {
            Residence::Empty => [0; 2],
            Residence::Cpu(out) => out.borrow().iat.counts,
            Residence::Active(lease) => [lease.forwards, submitted - lease.forwards],
            // A clone already has its own read. Never request a second one.
            Residence::Snapshot(reply) | Residence::Closed(reply, _) => {
                reply.wait().as_ref().map_or([0; 2], |out| out.counts)
            }
        }
    }

    pub(in crate::flows) fn finish(&mut self, timestamp_us: i64) -> bool {
        let reply = match &self.0 {
            Residence::Empty | Residence::Cpu(_) | Residence::Closed(_, _) => return false,
            Residence::Snapshot(reply) => Arc::clone(reply),
            Residence::Active(slot) => slot.read(),
        };
        // A read is queued before the slot goes back to the same lane.
        self.0 = Residence::Closed(reply, timestamp_us);
        true
    }

    pub(in crate::flows) fn closed_at(&self) -> Option<i64> {
        match self.0 {
            Residence::Closed(_, ts) => Some(ts),
            _ => None,
        }
    }

    fn restore(&self, start: i64) -> Summaries {
        let reply = match &self.0 {
            Residence::Empty => return Summaries::default(),
            Residence::Cpu(_) => unreachable!("CPU owner already has summaries"),
            Residence::Active(slot) => slot.read(),
            Residence::Snapshot(reply) | Residence::Closed(reply, _) => Arc::clone(reply),
        };
        // A cancelled read is only reachable during failed-command teardown.
        // No projection of such a result may pass the writer's failure gate.
        match reply.wait() {
            Some(summary) => summary.unpack(start),
            None => {
                debug_assert!(failed());
                Summaries::default()
            }
        }
    }

    // Jumbo, cloned snapshot receiving new packets, or capacity exhaustion.
    // Resume permanently on the CPU, in original order.
    pub(super) fn cpu(&mut self, start: i64) -> &mut Summaries {
        if !matches!(self.0, Residence::Cpu(_)) {
            self.0 = Residence::Cpu(self.restore(start).into());
        }
        let Residence::Cpu(out) = &mut self.0 else {
            unreachable!()
        };
        out.borrow_mut()
    }

    pub(super) fn snapshot(
        &self,
        pending: &[u32],
        layout: Layout,
        start: i64,
    ) -> Cow<'_, Summaries> {
        if let Residence::Cpu(out) = &self.0 {
            return samples::snapshot(pending, layout, start, Some(out.borrow()));
        }
        let mut out = self.restore(start);
        samples::fold(pending, layout, start, &mut out);
        Cow::Owned(out)
    }
}

struct Worker {
    driver: Driver,
    folds: Vec<Fold>,
    ids: Vec<u32>,
    replies: Vec<Pending>,
    results: Vec<Summary>,
    pending_read: Vec<bool>,
    samples: u64,
    submits: u64,
    gathers: u64,
    reads: u64,
    resets: u64,
    clashes: u64,
}

impl Worker {
    fn open(path: &Path, slots: u32) -> Result<Self> {
        Ok(Self {
            driver: Driver::create(path, slots)?,
            folds: Vec::with_capacity(MAX_BATCH),
            ids: Vec::with_capacity(MAX_BATCH),
            replies: Vec::with_capacity(MAX_BATCH),
            results: (0..MAX_BATCH).map(|_| Summary::default()).collect(),
            pending_read: vec![false; slots as usize],
            samples: 0,
            submits: 0,
            gathers: 0,
            reads: 0,
            resets: 0,
            clashes: 0,
        })
    }

    fn flush(&mut self) -> Result<()> {
        if !self.folds.is_empty() {
            self.driver.submit(&self.folds)?;
            self.submits += 1;
            self.folds.clear();
        }
        if !self.ids.is_empty() {
            self.driver.gather(&self.ids, &mut self.results)?;
            self.gathers += 1;
            self.reads += self.ids.len() as u64;
            for (i, reply) in self.replies.drain(..).enumerate() {
                let slot = self.ids[i] as usize;
                self.pending_read[slot] = false;
                assert!(reply
                    .0
                    .set(Some(std::mem::take(&mut self.results[i])))
                    .is_ok());
            }
            self.ids.clear();
        }
        Ok(())
    }

    fn push(&mut self, request: Request) -> Result<()> {
        match request {
            Request::Apply(fold) => {
                // A snapshot, released slot or clone may still be waiting
                // for this slot's *previous* generation.
                if self.pending_read[fold.slot as usize] {
                    self.clashes += 1;
                    self.flush()?;
                }
                self.samples += u64::from(fold.count);
                self.resets += u64::from(fold.reset);
                self.folds.push(fold);
            }
            Request::Read(id, reply) => {
                self.pending_read[id as usize] = true;
                self.ids.push(id);
                self.replies.push(reply);
            }
        }
        if self.folds.len() == MAX_BATCH || self.ids.len() == MAX_BATCH {
            self.flush()?;
        }
        Ok(())
    }

    fn run(&mut self, queues: &[Receiver<Request>], bus: &Bus) -> Result<()> {
        let mut last = Instant::now();
        let mut report = last;
        loop {
            let stopping = bus.stopping.load(Ordering::Acquire);
            let mut work = false;
            for queue in queues {
                for request in queue.try_iter().take(QUANTUM) {
                    self.push(request)?;
                    work = true;
                }
            }
            if last.elapsed() >= MAX_WAIT || stopping {
                self.flush()?;
                last = Instant::now();
                if last.duration_since(report) >= Duration::from_secs(1) {
                    report = last;
                    log::info!("GpuFoldProgress submitted_samples={} submits={} gathers={} reads={} blocked={} cpu_fallbacks={}",
                        self.samples, self.submits, self.gathers, self.reads,
                        bus.full.load(Ordering::Relaxed), bus.exhausted.load(Ordering::Relaxed));
                }
            }
            if !work {
                if stopping {
                    break;
                }
                thread::yield_now();
            }
        }
        Ok(())
    }
}

fn install(slots: u32) -> Result<Vec<Receiver<Request>>> {
    let mut lanes = Vec::with_capacity(LANES);
    let mut queues = Vec::with_capacity(LANES);
    for first in 0..LANES {
        let slots = (first as u32..slots).step_by(LANES);
        let mut free = VecDeque::new();
        free.try_reserve_exact(slots.len())
            .context("reserving GPU slots")?;
        free.extend(slots);
        let (tx, rx) = sync_channel(CAPACITY);
        lanes.push(Lane {
            tx,
            free: Mutex::new(free),
        });
        queues.push(rx);
    }
    let bus = Bus {
        lanes,
        stopping: AtomicBool::new(false),
        full: AtomicUsize::new(0),
        exhausted: AtomicUsize::new(0),
    };
    ensure!(BUS.set(bus).is_ok(), "GPU worker was already started");
    Ok(queues)
}

fn serve(path: &Path, slots: u32, ready: SyncSender<()>) -> Result<()> {
    // Successful device allocation precedes every slot-sized Rust allocation.
    let mut worker = Worker::open(path, slots)?;
    let queues = install(slots)?;
    let bus = BUS.get().unwrap();
    ready.send(()).context("GPU startup cancelled")?;
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker.run(&queues, bus)))
            .map_err(|_| anyhow::anyhow!("GPU worker panicked"))
            .and_then(std::convert::identity);
    if result.is_err() {
        fail();
    }
    // Unblock producers and readers before synchronizing the device.
    drop(queues);
    worker.replies.clear();
    let shutdown = worker.driver.finish();
    result.and(shutdown)?;
    log::info!("GpuFold samples={} resets={} clashes={} submits={} gathers={} reads={} blocked={} cpu_fallbacks={}",
        worker.samples, worker.resets, worker.clashes, worker.submits, worker.gathers, worker.reads,
        bus.full.load(Ordering::Relaxed), bus.exhausted.load(Ordering::Relaxed));
    Ok(())
}

fn capacity(value: &str) -> Result<u32> {
    let slots = value
        .parse::<u32>()
        .context("invalid RUSTIFLOW_GPU_SLOTS")?;
    ensure!(
        slots <= MAX_SLOTS,
        "RUSTIFLOW_GPU_SLOTS must be in 0..={MAX_SLOTS}"
    );
    Ok(slots)
}

type Owner = thread::JoinHandle<Result<()>>;

fn join(thread: Owner) -> Result<()> {
    thread
        .join()
        .map_err(|_| anyhow::anyhow!("GPU worker panicked"))?
}

/// A CLI command has a single GPU owner. The default configuration does
/// not load the library, spawn a thread or allocate any queue storage.
pub(crate) struct Session(Option<Owner>);

impl Session {
    pub(crate) fn from_env(features: crate::args::FlowType) -> Result<Self> {
        if features != crate::args::FlowType::Rustiflow {
            return Ok(Self(None));
        }
        match std::env::var("RUSTIFLOW_GPU_SLOTS") {
            Ok(raw) => Self::start(&raw),
            Err(std::env::VarError::NotPresent) => Ok(Self(None)),
            Err(error) => Err(error).context("reading RUSTIFLOW_GPU_SLOTS"),
        }
    }

    pub(in crate::flows) fn start(raw: &str) -> Result<Self> {
        let slots = capacity(raw)?;
        if slots == 0 {
            return Ok(Self(None));
        }
        let path = PathBuf::from(
            std::env::var_os("RUSTIFLOW_GPU_LIBRARY")
                .context("RUSTIFLOW_GPU_LIBRARY must name a trusted absolute library path")?,
        );
        ensure!(
            path.is_absolute(),
            "RUSTIFLOW_GPU_LIBRARY must be an absolute path"
        );
        let (ready, started) = sync_channel(0);
        let thread = thread::Builder::new()
            .name("gpu-fold".into())
            .spawn(move || serve(&path, slots, ready))
            .context("starting GPU worker")?;
        if started.recv().is_err() {
            join(thread).context("initializing GPU worker")?;
            anyhow::bail!("GPU worker stopped during startup");
        }
        log::info!(
            "GpuFold ready slots={slots} lanes={LANES} capacity={CAPACITY} batch={MAX_BATCH}"
        );
        Ok(Self(Some(thread)))
    }

    pub(crate) fn finish(&mut self) -> Result<()> {
        if let Some(thread) = self.0.take() {
            BUS.get().unwrap().stopping.store(true, Ordering::Release);
            join(thread).context("GPU fold failed, output is incomplete")?;
            ensure!(!failed(), "GPU fold cancelled, output is incomplete");
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Err(error) = self.finish() {
            log::error!("{error:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_slot_configuration() {
        assert_eq!(capacity("0").unwrap(), 0);
        assert_eq!(capacity("1").unwrap(), 1);
        assert_eq!(capacity("1048576").unwrap(), MAX_SLOTS);
        for bad in ["", "-1", "1048577", "4294967295", "4294967296", "NaN"] {
            assert!(capacity(bad).is_err(), "{bad}");
        }
    }
}
