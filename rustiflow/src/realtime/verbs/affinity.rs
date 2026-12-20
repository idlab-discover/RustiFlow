//! Poll on separate allowed CPUs, restoring the blocking pool thread on exit.
use libc::cpu_set_t;
use std::{io, mem::size_of};

pub(super) struct Affinity(cpu_set_t);

fn apply(mask: &cpu_set_t) -> io::Result<()> {
    // SAFETY: pid 0 targets the calling thread. mask has exactly the supplied size.
    if unsafe { libc::sched_setaffinity(0, size_of::<cpu_set_t>(), mask) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Affinity {
    pub(super) fn pin(index: usize) -> io::Result<Self> {
        // SAFETY: cpu_set_t is a fixed-size bitset. Zero initializes an empty set.
        let mut allowed: cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: allowed is writable for exactly the requested number of bytes.
        if unsafe { libc::sched_getaffinity(0, size_of::<cpu_set_t>(), &mut allowed) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let cpu = (0..libc::CPU_SETSIZE as usize)
            // SAFETY: CPU indices are restricted to the bitset's range.
            .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &allowed) })
            .nth(index)
            .ok_or_else(|| io::Error::other("not enough CPUs for receive queues"))?;
        let mut selected = allowed;
        // SAFETY: cpu is an in-range bit index and selected is a valid bitset.
        unsafe {
            libc::CPU_ZERO(&mut selected);
            libc::CPU_SET(cpu, &mut selected);
        }
        apply(&selected)?;
        Ok(Self(allowed))
    }
}

impl Drop for Affinity {
    fn drop(&mut self) {
        if let Err(error) = apply(&self.0) {
            log::warn!("Failed to restore CPU affinity: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinning_is_scoped_to_the_worker() {
        std::thread::spawn(|| {
            let allowed = std::thread::available_parallelism().unwrap();
            {
                let _guard = Affinity::pin(0).unwrap();
                assert_eq!(std::thread::available_parallelism().unwrap().get(), 1);
                assert!(Affinity::pin(1).is_err());
            }
            assert_eq!(std::thread::available_parallelism().unwrap(), allowed);
        })
        .join()
        .unwrap();
    }
}
