"""Offline regression tests for benchmark artifact indexing."""
from argparse import Namespace
import json
from pathlib import Path
import tempfile
import unittest

import duckdb

from history import inspect_export, observations


class ExportIndexTest(unittest.TestCase):
    def test_grouped_events_are_visible_without_drops(self):
        self.assertEqual(observations(dict(offered_fraction_of_target=1, grouped_skbs=2)),
                         "TC observed grouped segments. Compare packet counts before aggregation.")

    def test_peer_snapshots_and_background(self):
        args = Namespace(peer="peer", peer_ip="192.0.2.1", local_ip="192.0.2.2")
        with tempfile.TemporaryDirectory() as temp, duckdb.connect() as db:
            path = Path(temp)
            endpoints = [{"local_port": port, "remote_port": 5555} for port in (1234, 1235)]
            (path / "client.json").write_text(json.dumps({"start": {"connected": endpoints}}))
            (path / "flows.csv").write_text(
                "source_ip,destination_ip,protocol,source_port,destination_port,flow_expire_cause,packet_count\n"
                "192.0.2.1,192.0.2.2,17,1234,5555,None,5\n"
                "192.0.2.1,192.0.2.2,17,1234,5555,Exporter Shutdown,10\n"
                "192.0.2.1,192.0.2.2,17,1235,5555,Exporter Shutdown,20\n"
                "192.0.2.1,192.0.2.2,17,4321,5555,Exporter Shutdown,100\n"
            )
            with (path / "flows.csv").open("a") as f:
                f.write("192.0.2.2,192.0.2.1,17,5555,1234,Exporter Shutdown,40\n")
            db.read_csv(str(path / "flows.csv")).write_parquet(str(path / "flows.parquet"))
            for mode in ("full-csv", "early-parquet"):
                with self.subTest(mode=mode):
                    self.assertEqual(inspect_export(db, args, path, mode),
                                     {"export_rows": 5, "benchmark_shutdown_rows": 2,
                                      "benchmark_shutdown_packets": 30})

            args.send_to_peer = True
            self.assertEqual(inspect_export(db, args, path, "full-parquet"),
                             {"export_rows": 5, "benchmark_shutdown_rows": 3,
                              "benchmark_shutdown_packets": 70})


if __name__ == "__main__":
    unittest.main()
