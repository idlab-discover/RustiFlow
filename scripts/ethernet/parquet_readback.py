"""Archive Tier 2 files on the controller and project Parquet for packet checks."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from gauntlet import manifest_digest, member_path

# Only these fields need a temporary CSV after validating all columns.
FIELDS = (
    "source_ip destination_ip protocol source_port destination_port packet_count "
    "flow_expire_cause tcp_handshake_completed tcp_close_style total_syn_flag_count "
    "total_fin_flag_count active_total idle_total iat_total fwd_packet_count bwd_packet_count "
    "total_ack_flag_count flow_retransmission_count fwd_payload_len_total bwd_payload_len_total "
    "payload_len_total header_len_total packet_len_total fwd_header_len_total "
    "bwd_header_len_total header_len_min header_len_max"
).split()


def trial_name(metrics):
    trial = Path(metrics["remote_dir"]).name
    if not re.fullmatch(r"trial-[A-Za-z0-9_-]+", trial):
        raise ValueError("unexpected receiver directory")
    return trial


def checked_members(base, metrics):
    members = metrics.get("export_members")
    if not isinstance(members, list) or not members:
        raise ValueError("missing export manifest")
    paths = [member_path(base, i + 1) for i in range(len(members))]
    for path, entry in zip(paths, members, strict=True):
        if (not isinstance(entry, dict) or set(entry) != {"name", "bytes", "sha256"}
                or entry["name"] != path.name or type(entry["bytes"]) is not int or entry["bytes"] <= 0
                or not isinstance(entry["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", entry["sha256"])):
            raise ValueError("invalid export member")
    if (type(metrics.get("export_bytes")) is not int
            or sum(m["bytes"] for m in members) != metrics["export_bytes"]
            or manifest_digest(members) != metrics.get("export_sha256")):
        raise ValueError("invalid export manifest")
    return paths


def receive_members(stream, members, directory):
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for item, entry in zip(archive, members, strict=True):
            if (item.type != tarfile.REGTYPE or item.linkname or item.sparse is not None
                    or item.name != entry["name"] or item.size != entry["bytes"]):
                raise ValueError("unexpected archive member")
            with archive.extractfile(item) as source, (directory / entry["name"]).open("x+b") as draft:
                shutil.copyfileobj(source, draft)
                draft.seek(0)
                if hashlib.file_digest(draft, "sha256").hexdigest() != entry["sha256"]:
                    raise ValueError(f"damaged export member {item.name}")
        # The iterator consumes the first zero block. Include tarfile's read-ahead.
        padding = archive.fileobj.read(tarfile.RECORDSIZE + 1)
        if not padding or len(padding) % tarfile.BLOCKSIZE or padding.strip(b"\0"):
            raise ValueError("invalid archive trailer")


def archive_series(case, out, metrics, ssh):
    kind = case["projection"]
    if kind not in ("csv", "parquet"):
        raise ValueError("unexpected export format")
    paths = checked_members(out / f"flows.{kind}", metrics)
    if any(out.glob("flows.*")):
        raise FileExistsError(f"export already exists in {out}")
    worker = str(Path(case["workdir"]) / "benchmark.py")
    command = ssh(case["receiver"], "sudo", "-n", "python3", "-B", worker,
                  "--archive", trial_name(metrics), kind)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as proc:
            receive_members(proc.stdout, metrics["export_members"], Path(tmp))
        if proc.returncode:
            raise RuntimeError("archive transfer failed")
        for path in paths:
            path.hardlink_to(Path(tmp) / path.name)
    return paths


def archive_parquet(case, out, metrics, ssh):
    if case.get("rotate_mib"):
        return archive_series(case, out, metrics, ssh)
    remote = Path(case["workdir"]) / trial_name(metrics) / "flows.parquet"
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
        destination.hardlink_to(draft)
    return [destination]


def check_member(data, path):
    from benchmark import full_schema

    columns = data.columns
    expected = full_schema(columns)
    if list(map(str, data.types)) != expected:
        raise ValueError(f"unexpected Parquet type in {path.name}")
    invalid = []
    for column, kind in zip(columns, expected, strict=True):
        invalid.append(f"{column} IS NULL")
        if kind in ("DOUBLE", "TIMESTAMP WITH TIME ZONE"):
            invalid.append(f"NOT isfinite({column})")
        elif kind == "VARCHAR":
            invalid.append(f"{column} = ''")
    # Force decoding even when footer statistics can answer every count.
    # Only the single aggregate row crosses into Python.
    (rows, bad, _), = data.aggregate(
        f"count(*), count(*) FILTER (WHERE {' OR '.join(invalid)}), "
        f"bit_xor(hash({','.join(columns)}))"
    ).fetchall()
    if bad:
        raise ValueError(f"invalid Parquet values in {path.name}")
    return rows


@contextmanager
def checked_projection(case, out, metrics, ssh):
    import duckdb
    from benchmark import FULL_HEADER_SHA256

    files = archive_parquet(case, out, metrics, ssh)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        fields = Path(tmp) / "fields.csv"
        with duckdb.connect(config={"threads": 4, "memory_limit": "512MB", "temp_directory": tmp}) as db:
            total = 0
            for path in files:
                rows = check_member(db.read_parquet(str(path)), path)
                if len(files) > 1 and not rows:
                    raise ValueError(f"empty Parquet member {path.name}")
                total += rows
            db.read_parquet(list(map(str, files))).project(",".join(FIELDS)).write_csv(str(fields), header=True)
            metrics.update(parquet_columns=203, parquet_schema_sha256=FULL_HEADER_SHA256,
                           export_schema_sha256=FULL_HEADER_SHA256, export_rows=total)
        yield fields
