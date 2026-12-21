"""Verify the finalized Tier 2 Parquet file on the controller, after capture."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

import duckdb

# Project only the fields used by the same per-flow checks as CSV. Preserve the
# full file for independent feature checks without installing DuckDB on RX.
FIELDS = (
    "source_ip destination_ip protocol source_port destination_port packet_count "
    "flow_expire_cause tcp_handshake_completed tcp_close_style total_syn_flag_count "
    "total_fin_flag_count active_total idle_total iat_total fwd_packet_count bwd_packet_count "
    "total_ack_flag_count flow_retransmission_count fwd_payload_len_total bwd_payload_len_total "
    "payload_len_total header_len_total packet_len_total fwd_header_len_total "
    "bwd_header_len_total header_len_min header_len_max"
).split()


@contextmanager
def checked_projection(case, out, metrics, ssh):
    trial = Path(metrics["remote_dir"]).name
    if not re.fullmatch(r"trial-[A-Za-z0-9_-]+", trial):
        raise ValueError("unexpected receiver directory")
    remote = Path(case["workdir"]) / trial / "flows.parquet"
    destination = out / "flows.parquet"
    if destination.exists():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        draft = Path(tmp) / destination.name
        command = ssh(case["receiver"], "sudo", "-n", "cat", "--", str(remote))
        with draft.open("xb") as file:
            subprocess.run(command, stdin=subprocess.DEVNULL, stdout=file, check=True)
        with draft.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        if draft.stat().st_size != metrics["export_bytes"] or digest != metrics["export_sha256"]:
            raise ValueError("incomplete Parquet transfer")
        draft.rename(destination)

        fields = Path(tmp) / "fields.csv"
        with duckdb.connect(config={"threads": 4}) as db:
            data = db.read_parquet(str(destination))
            columns = data.columns
            if len(columns) != 203 or len(set(columns)) != 203 or not set(FIELDS).issubset(columns):
                raise ValueError("unexpected RustiFlow Parquet schema")
            metrics["parquet_columns"] = len(columns)
            metrics["parquet_schema_sha256"] = hashlib.sha256(",".join(columns).encode()).hexdigest()
            data.project(",".join(FIELDS)).write_csv(str(fields), header=True)
        yield fields
