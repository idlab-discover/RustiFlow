//! Convert hardware timestamps to UTC with one constant offset per capture.
//! Sampling age against the same PHC avoids host/NIC drift and leaves IATs
//! untouched even if the host clock is corrected during a run.
use std::{
    fs::{self, File},
    os::fd::AsRawFd,
    path::Path,
};

use super::super::read_clock_us;
use anyhow::Context;

pub(super) struct Clock {
    file: File,
    pub(super) offset_us: i64,
}

impl Clock {
    pub(super) fn open(net: &Path) -> anyhow::Result<Self> {
        let name = fs::read_dir(net.join("device/ptp"))?
            .next()
            .context("missing hardware clock")??
            .file_name();
        let file = File::open(Path::new("/dev").join(name))?;
        let mut clock = Self { file, offset_us: 0 };
        let mut shortest = i64::MAX;
        for _ in 0..16 {
            let start = read_clock_us(libc::CLOCK_REALTIME)?;
            let phc = clock.now_us()?;
            let end = read_clock_us(libc::CLOCK_REALTIME)?;
            if end >= start && end - start < shortest {
                shortest = end - start;
                clock.offset_us = start + shortest / 2 - phc;
            }
        }
        anyhow::ensure!(shortest < i64::MAX, "could not calibrate hardware clock");
        log::info!(
            "Hardware clock offset_us={} read_window_us={shortest}",
            clock.offset_us
        );
        Ok(clock)
    }

    pub(super) fn now_us(&self) -> anyhow::Result<i64> {
        // Linux FD_TO_CLOCKID. The file stays open for this clock's lifetime.
        read_clock_us((!self.file.as_raw_fd() << 3) | 3)
    }
}
