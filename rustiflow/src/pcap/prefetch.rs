//! Overlap page-cache fills with parsing. All data still comes from ordered
//! file reads, so unsupported hints cannot change a record or mask a read error.
use std::{
    fs::File,
    io::{self, Read},
    os::fd::AsRawFd,
};

use io_uring::{opcode, squeue, types, IoUring};

// In the 8 MiB window, 512 KiB hints improved cold reads on both test
// machines. Two 4 MiB requests slowed one of them.
const CHUNK: u64 = 512 << 10;
const DEPTH: u32 = 16;
const MIN_FILE_BYTES: u64 = 256 << 20;

pub(super) struct Reader {
    hints: Option<Hints>,
    file: File,
    position: u64,
}

fn log_fallback(error: &io::Error) {
    log::warn!("io_uring prefetch unavailable, continuing with ordinary reads: {error}");
}

impl Reader {
    pub(super) fn new(file: File) -> Self {
        let hints = file
            .metadata()
            .ok()
            .filter(|m| m.is_file() && m.len() >= MIN_FILE_BYTES)
            .and_then(|m| Hints::new(m.len()).inspect_err(log_fallback).ok());
        Self {
            hints,
            file,
            position: 0,
        }
    }
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.hints.as_mut().is_some_and(|hints| {
            hints
                .schedule(&self.file, self.position)
                .inspect_err(log_fallback)
                .is_err()
        }) {
            self.hints = None;
        }
        let n = self.file.read(buf)?;
        self.position += n as u64;
        Ok(n)
    }
}

struct Hints {
    ring: IoUring,
    len: u64,
    next: u64,
    outstanding: u32,
}

impl Hints {
    fn new(len: u64) -> io::Result<Self> {
        Ok(Self {
            ring: IoUring::new(DEPTH)?,
            len,
            next: 0,
            outstanding: 0,
        })
    }

    fn schedule(&mut self, file: &File, position: u64) -> io::Result<()> {
        for completion in self.ring.completion() {
            self.outstanding -= 1;
            if completion.result() < 0 {
                return Err(io::Error::from_raw_os_error(-completion.result()));
            }
        }
        // Never block the parser on an advisory request. Skip any range the
        // reader passed while earlier hints were still in flight.
        self.next = self.next.max(position);
        let end = self.len.min(position + u64::from(DEPTH) * CHUNK);
        let mut queued = 0;
        while self.next < end && self.outstanding < DEPTH {
            let hint = opcode::Fadvise::new(
                types::Fd(file.as_raw_fd()),
                CHUNK as libc::off_t,
                libc::POSIX_FADV_WILLNEED,
            )
            .offset(self.next)
            .build()
            .flags(squeue::Flags::ASYNC);
            // SAFETY: Fadvise contains only a live file descriptor and scalar
            // arguments. No userspace buffer is borrowed by the kernel.
            unsafe { self.ring.submission().push(&hint) }.map_err(io::Error::other)?;
            self.next += CHUNK;
            self.outstanding += 1;
            queued += 1;
        }
        if queued != 0 && self.ring.submit()? != queued {
            return Err(io::Error::other("partial readahead submission"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Seek, Write};

    use super::*;

    #[test]
    fn hints_do_not_move_the_cursor_or_define_eof() -> io::Result<()> {
        let mut file = tempfile::tempfile()?;
        assert!(Reader::new(file.try_clone()?).hints.is_none());
        // Make a sparse file large enough for the normal hint path, then
        // shorten it after opening. Only read() may decide where EOF is.
        file.set_len(MIN_FILE_BYTES)?;
        let mut reader = Reader::new(file.try_clone()?);
        let len = (DEPTH as usize + 1) * CHUNK as usize + 23;
        let expected: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        file.write_all(&expected)?;
        file.set_len(len as u64)?;
        file.rewind()?;
        let mut actual = Vec::new();
        let mut chunk = vec![0; CHUNK as usize - 31];
        loop {
            let n = reader.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            actual.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(actual.len(), expected.len());
        assert!(actual == expected);
        Ok(())
    }
}
