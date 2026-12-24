"""Offline, unprivileged transfer and accounting checks for rotated exports."""
import argparse
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from benchmark import csv_summary, export_counter, parse_args
from calibrate import tuple_digest
from gauntlet import (capture_command, capture_summary, export_manifest, manifest_digest,
                      member_path, stream_archive)
from parquet_readback import archive_series


class RotationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "controller"
        self.trial = self.root / "trial-abc"
        self.out.mkdir()
        self.trial.mkdir()
        self.base = self.trial / "flows.csv"
        self.case = dict(workdir="lab", receiver="rx", projection="csv", rotate_mib=1)
        self.archive = self.root / "transfer.tar"

    def ssh(self, host, *command):
        self.assertEqual((host, *command), ("rx", "sudo", "-n", "python3", "-B",
                                             "lab/benchmark.py", "--archive", "trial-abc", "csv"))
        return ["cat", str(self.archive)]

    def manifest(self):
        return dict(remote_dir=str(self.trial), **export_manifest(self.base))

    def test_cli_and_live_size_across_publication(self):
        argv = ["--sender", "s", "--receiver", "r", "--tx", "t", "--rx", "r",
                "--workdir", "lab", "--out", "out", "--rate", "200", "--rotate-mib"]
        self.assertEqual(parse_args(argv + ["2"]).rotate_mib, 2)
        for rest in (["0"], ["-1"], [str(1 << 44)], ["1", "--calibrate-only"],
                     ["1", "--verbs-queues", "2", "--csv-visibility-ms", "5"]):
            with self.subTest(rest=rest), patch("sys.stderr"), self.assertRaises(SystemExit):
                parse_args(argv + rest)
        args = argparse.Namespace(binary="rf", out=self.trial, rx="r", export="full-csv", rotate_mib=2)
        cmd = capture_command(args)
        self.assertEqual(cmd[cmd.index("--rotate-mib") + 1], "2")
        size = export_counter(self.base, True)
        first = member_path(self.base, 1)
        active = Path(str(first) + ".partial")
        active.write_bytes(b"abc")
        self.assertEqual(size(), 3)
        first.hardlink_to(active)
        self.assertEqual(size(), 3)
        active.unlink()
        member_path(self.base, 2).write_bytes(b"de")
        self.assertEqual(size(), 5)
        (self.trial / "capture-usage.json").write_text("{}")
        (self.trial / "capture.log").write_text(
            "matched_packets=3, submitted_events=3, dropped_packets=0\nTotal dropped packets: 0\n")
        self.assertEqual(capture_summary(args), dict(matched=3, submitted=3, ring_dropped=0,
                                                     **export_manifest(self.base)))

    def test_receiver_rejects_gaps_partial_files_links_and_fifos(self):
        first = member_path(self.base, 1)
        first.write_bytes(b"abc")
        second = member_path(self.base, 2)
        for path, create in [(member_path(self.base, 3), Path.touch),
                             (Path(str(second) + ".partial"), Path.touch),
                             (second, lambda p: p.symlink_to(first)),
                             (second, lambda p: p.hardlink_to(first)), (second, os.mkfifo)]:
            create(path)
            with self.subTest(path=path), self.assertRaises((ValueError, OSError)):
                self.manifest()
            path.unlink()

    def test_csv_rows_are_counted_across_members_once(self):
        names = "source_ip,destination_ip,protocol,source_port,destination_port,packet_count"
        header = names + "".join(f",x{i}" for i in range(197)) + "\n"
        for i in (1, 2):
            line = f"198.18.0.1,198.19.0.1,17,9,10000,{i}" + ",0" * 197 + "\n"
            member_path(self.base, i).write_text(header + line)
        metrics = self.manifest()
        with patch("gauntlet.__file__", str(self.root / "gauntlet.py")):
            with self.archive.open("wb") as stream, redirect_stdout(argparse.Namespace(buffer=stream)):
                stream_archive("trial-abc", "csv")
        files = archive_series(self.case, self.out, metrics, self.ssh)
        self.assertEqual(csv_summary(files, 1), dict(csv_packets=3, exported=3, active_tuples=1,
                                                     counts_sha256=tuple_digest([3])))
        with self.assertRaises(FileExistsError):
            archive_series(self.case, self.out, metrics, self.ssh)
        files[-1].write_text(header)
        with self.assertRaisesRegex(ValueError, "empty"):
            csv_summary(files, 1)
        files[-1].write_text(header.replace("x123", "changed") + line)
        with self.assertRaisesRegex(ValueError, "schema"):
            csv_summary(files, 1)

    def test_bad_manifest_or_stream_never_installs_a_member(self):
        for i in (1, 2):
            member_path(self.base, i).write_bytes(b"abc")
        metrics = self.manifest()
        for bad in [dict(export_bytes=7), dict(export_sha256="0" * 64)]:
            with self.assertRaisesRegex(ValueError, "manifest"):
                archive_series(self.case, self.out, {**metrics, **bad}, self.ssh)
        members = metrics["export_members"] * 2
        tampered = dict(metrics, export_members=members, export_bytes=12,
                        export_sha256=manifest_digest(members))
        with self.assertRaisesRegex(ValueError, "member"):
            archive_series(self.case, self.out, tampered, self.ssh)
        for fault in ("missing", "extra", "name", "bytes", "digest", "link", "fifo", "tail", "truncated"):
            with tarfile.open(self.archive, "w") as archive:
                for index in range(1, {"missing": 2, "extra": 4}.get(fault, 3)):
                    item = tarfile.TarInfo(member_path(self.base, index).name)
                    data = b"abc"
                    if index == 2:
                        if fault == "name":
                            item.name = "../escape"
                        if fault == "bytes":
                            data = b"abcd"
                        if fault == "digest":
                            data = b"bad"
                        item.type = {"link": tarfile.SYMTYPE, "fifo": tarfile.FIFOTYPE}.get(fault, item.type)
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
            if fault == "tail":
                with self.archive.open("ab") as file:
                    file.write(b"unexpected data")
            if fault == "truncated":
                self.archive.write_bytes(self.archive.read_bytes()[:2048])
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                archive_series(self.case, self.out, metrics, self.ssh)
            self.assertEqual(list(self.out.iterdir()), [])
            self.assertFalse((self.root / "escape").exists())
