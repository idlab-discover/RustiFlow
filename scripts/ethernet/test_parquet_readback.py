"""Small offline fixtures for the post-capture Parquet check."""
from contextlib import redirect_stderr
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import duckdb

from benchmark import csv_summary, field_type, parse_args
from parquet_readback import checked_projection, FIELDS


class ParquetReadbackTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.source = self.out / "source.parquet"
        self.case = dict(receiver="rx", workdir="lab")
        self.metrics = dict(remote_dir="/home/user/lab/trial-abc_1")
        # Pin the order of the small fixture's named fields without copying the production header.
        self.columns = [*FIELDS, "timestamp_first", "timestamp_last", "up_down_ratio"]
        self.columns.extend(f"field{i}" for i in range(203 - len(self.columns)))
        self.fingerprint = hashlib.sha256(",".join(self.columns).encode()).hexdigest()
        self.enterContext(patch("benchmark.FULL_HEADER_SHA256", self.fingerprint))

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

    def make_source(self, width=203, wrong_type=None, **overrides):
        values = dict(source_ip="'198.18.0.1'", destination_ip="'198.19.0.1'", protocol=17,
                      source_port=9, destination_port=10000, packet_count=17,
                      timestamp_first="'2026-01-03 03:04:05+00'", timestamp_last="'2026-01-03 03:04:05+00'")
        values.update(overrides)
        fields = []
        for column in self.columns[:width]:
            kind = "VARCHAR" if column == wrong_type else field_type(column)
            fields.append(f"CAST({values.get(column, 0)} AS {kind}) AS {column}")
        with duckdb.connect() as db:
            db.sql("SELECT " + ", ".join(fields)).write_parquet(str(self.source))
        data = self.source.read_bytes()
        self.metrics.update(export_bytes=len(data), export_sha256=hashlib.sha256(data).hexdigest())
        return self.fingerprint

    def ssh(self, host, *command):
        self.assertEqual((host, *command), ("rx", "sudo", "-n", "cat", "--", "lab/trial-abc_1/flows.parquet"))
        return ["cat", str(self.source)]

    def test_projects_counts_and_retains_all_columns(self):
        fingerprint = self.make_source()
        with checked_projection(self.case, self.out, self.metrics, self.ssh) as fields:
            result = csv_summary(fields, 1)
        self.assertEqual((result["csv_packets"], result["exported"], result["active_tuples"]), (17, 17, 1))
        self.assertEqual(self.metrics["parquet_schema_sha256"], fingerprint)
        self.assertEqual((self.metrics["export_schema_sha256"], self.metrics["export_rows"]), (fingerprint, 1))
        self.assertEqual((self.out / "flows.parquet").read_bytes(), self.source.read_bytes())
        self.assertFalse(fields.exists())

    def test_partial_session_header_lengths_survive_projection(self):
        self.make_source(protocol=6, destination_port=10001, packet_count=2, fwd_packet_count=1,
                         bwd_packet_count=1, total_syn_flag_count=2, total_ack_flag_count=1,
                         flow_expire_cause="'Exporter Shutdown'", header_len_total=48, packet_len_total=88,
                         fwd_header_len_total=24, bwd_header_len_total=24, header_len_min=24, header_len_max=24)
        with checked_projection(self.case, self.out, self.metrics, self.ssh) as fields:
            for profile in ("mss", "timestamp", "none"):
                result = csv_summary(fields, 2, "mixed-sessions", tcp_options=profile)
                self.assertEqual(result["invalid_rows"], int(profile != "mss"))

    def test_tagged_udp_accepts_integral_double_lengths_from_parquet(self):
        self.make_source(packet_count=2, header_len_total="16::DOUBLE", packet_len_total="3000::DOUBLE",
                         payload_len_total="2944::DOUBLE")
        with checked_projection(self.case, self.out, self.metrics, self.ssh) as fields:
            result = csv_summary(fields, 1, udp_frame=1518)
        self.assertEqual((result["invalid_rows"], result["payload_bytes"]), (0, 2944))

    def test_tagged_udp_rejects_fractional_payloads(self):
        self.make_source(payload_len_total="2944.5::DOUBLE")
        with checked_projection(self.case, self.out, self.metrics, self.ssh) as fields:
            with self.assertRaisesRegex(ValueError, "non-integer payload total"):
                csv_summary(fields, 1, udp_frame=1518)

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

    def test_unprojected_parquet_page_is_read(self):
        self.make_source()
        with duckdb.connect() as db:
            offset, = db.execute("SELECT data_page_offset FROM parquet_metadata(?) "
                                 "WHERE path_in_schema='field100'", [str(self.source)]).fetchone()
        with self.source.open("r+b") as file:
            file.seek(offset)
            file.write(bytes(8))
        self.metrics.update(export_sha256=hashlib.sha256(self.source.read_bytes()).hexdigest())
        with self.assertRaises(duckdb.Error):
            with checked_projection(self.case, self.out, self.metrics, self.ssh):
                self.fail("readback skipped a damaged data page")

    @patch("parquet_readback.archive_series")
    def test_rotated_projection_checks_each_schema_before_aggregating(self, archive):
        first = self.out / "first.parquet"
        self.make_source(packet_count=7)
        self.source.rename(first)
        archive.return_value = [first, self.source]
        self.case.update(rotate_mib=1, projection="parquet")
        self.make_source(packet_count=11)
        with checked_projection(self.case, self.out, self.metrics, self.ssh) as fields:
            self.assertEqual(csv_summary(fields, None), dict(csv_packets=18, exported=18))
        for change in (dict(width=202), dict(wrong_type="field100"), dict(field100="NULL"),
                       dict(field100="'NaN'"), dict(flow_expire_cause="''")):
            self.make_source(**change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "schema|type|values"):
                with checked_projection(self.case, self.out, self.metrics, self.ssh):
                    self.fail("accepted inconsistent schemas")

    @patch("parquet_readback.subprocess.run")
    def test_rejects_unexpected_trial_name_before_transfer(self, run):
        self.metrics["remote_dir"] = "/home/user/lab/.."
        with self.assertRaisesRegex(ValueError, "receiver directory"):
            with checked_projection(self.case, self.out, self.metrics, self.ssh):
                self.fail("unexpectedly read a file outside the trial")
        run.assert_not_called()
