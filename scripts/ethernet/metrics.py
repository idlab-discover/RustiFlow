"""Linux host CPU during load and RustiFlow CPU/RSS through final flush."""
import os
from pathlib import Path
import subprocess
import time


def host_ticks():
    # Guest time is already included in user and nice.
    ticks = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(ticks), sum(ticks) - ticks[3] - ticks[4]


def process_ticks(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


class LoadWindow:
    def __init__(self, proc):
        self.proc = proc
        self.start = time.monotonic()
        self.total, self.busy = host_ticks()
        self.ticks = process_ticks(proc.pid) if proc else None

    def finish(self):
        elapsed = time.monotonic() - self.start
        total, busy = host_ticks()
        data = {"load_seconds": elapsed,
                "host_cpu_pct": 100 * (busy - self.busy) / max(1, total - self.total)}
        if self.proc:
            seconds = (process_ticks(self.proc.pid) - self.ticks) / os.sysconf("SC_CLK_TCK")
            data["capture_load_cpu_pct"] = 100 * seconds / elapsed
        return data


def wait_usage(proc, timeout):
    deadline = time.monotonic() + timeout
    while True:
        pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
        if pid:
            proc.returncode = os.waitstatus_to_exitcode(status)
            return {"capture_peak_rss_kib": usage.ru_maxrss, "capture_user_s": usage.ru_utime,
                    "capture_system_s": usage.ru_stime}
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        time.sleep(0.05)
