"""Small offline fixtures for the post-capture Parquet check."""
from contextlib import redirect_stderr
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import duckdb

from benchmark import csv_summary, parse_args
from parquet_readback import checked_projection, FIELDS


class ParquetReadbackTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.source = self.out / "source.parquet"
        self.case = dict(receiver="rx", workdir="lab")
        self.metrics = dict(remote_dir="/home/user/lab/trial-abc_1")

    def test_queue_requires_the_selected_export(self):
        base = ["--sender", "tx", "--receiver", "rx", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--rate", "200", "--out", str(self.out)]
        args = parse_args([*base, "--export", "parquet", "--parquet-queue-capacity", "1"])
        self.assertEqual((args.projection, args.parquet_queue_capacity), ("parquet", 1))
        self.assertEqual(parse_args(base).projection, "csv")
        for extra in [["--parquet-queue-capacity", "1"],
                      ["--export", "parquet", "--csv-queue-capacity", "1"],
                      ["--export", "parquet", "--parquet-queue-capacity", "0"]]:
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args([*base, *extra])

    def make_source(self, width=203):
        values = dict(source_ip="'198.18.0.1'", destination_ip="'198.19.0.1'", protocol=17,
                      source_port=9, destination_port=10000, packet_count=17)
        columns = list(FIELDS) + [f"field{i}" for i in range(width - len(FIELDS))]
        fields = ", ".join(f"{values.get(c, 0)} AS {c}" for c in columns)
        with duckdb.connect() as db:
            db.sql("SELECT " + fields).write_parquet(str(self.source))
        data = self.source.read_bytes()
        self.metrics.update(export_bytes=len(data), export_sha256=hashlib.sha256(data).hexdigest())
        return hashlib.sha256(",".join(columns).encode()).hexdigest()

    def ssh(self, host, *command):
        self.assertEqual((host, *command), ("rx", "sudo", "-n", "cat", "--", "lab/trial-abc_1/flows.parquet"))
        return ["cat", str(self.source)]

    def test_projects_counts_and_retains_all_columns(self):
        fingerprint = self.make_source()
        with checked_projection(self.case, self.out, self.metrics, self.ssh) as fields:
            result = csv_summary(fields, 1)
        self.assertEqual((result["csv_packets"], result["exported"], result["active_tuples"]), (17, 17, 1))
        self.assertEqual(self.metrics["parquet_schema_sha256"], fingerprint)
        self.assertEqual((self.out / "flows.parquet").read_bytes(), self.source.read_bytes())
        self.assertFalse(fields.exists())

    def test_transfer_mismatch_never_publishes_a_file(self):
        self.make_source()
        for bad in [dict(export_bytes=1), dict(export_sha256="0" * 64)]:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "incomplete Parquet"):
                with checked_projection(self.case, self.out, {**self.metrics, **bad}, self.ssh):
                    self.fail("unexpectedly read a damaged file")
            self.assertFalse((self.out / "flows.parquet").exists())

    def test_missing_columns_fail_readback(self):
        self.make_source(202)
        with self.assertRaisesRegex(ValueError, "schema"):
            with checked_projection(self.case, self.out, self.metrics, self.ssh):
                self.fail("unexpectedly read an incomplete schema")

    @patch("parquet_readback.subprocess.run")
    def test_rejects_unexpected_trial_name_before_transfer(self, run):
        self.metrics["remote_dir"] = "/home/user/lab/.."
        with self.assertRaisesRegex(ValueError, "receiver directory"):
            with checked_projection(self.case, self.out, self.metrics, self.ssh):
                self.fail("unexpectedly read a file outside the trial")
        run.assert_not_called()
