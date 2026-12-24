"""Typed fixture values and tolerances shared by offline and live checks."""

import csv
from datetime import datetime
from math import isclose


def csv_values(reader, schema):
    columns = next(reader)
    if len(set(columns)) != len(columns) or set(columns) != schema.keys():
        raise ValueError(f"CSV fields differ: {set(columns) ^ schema.keys()}")

    def parse(name, value):
        if schema[name] is datetime:
            if not value.endswith(" UTC"):
                raise ValueError(f"expected UTC timestamp, got {value}")
            return datetime.fromisoformat(value[:-4] + "+00:00")
        return schema[name](value)

    return [{k: parse(k, v) for k, v in zip(columns, row, strict=True)} for row in reader]


def read_csv(path, schema):
    with path.open(newline="") as data:
        return csv_values(csv.reader(data, strict=True), schema)


def read_parquet(path, schema):
    import duckdb

    physical = {
        int: "BIGINT",
        str: "VARCHAR",
        float: "DOUBLE",
        datetime: "TIMESTAMP WITH TIME ZONE",
    }
    with duckdb.connect(config={"threads": 1}) as db:
        data = db.read_parquet(str(path))
        fields = dict(zip(data.columns, map(str, data.types), strict=True))
        if fields != {k: physical[t] for k, t in schema.items()}:
            raise ValueError(f"unexpected Parquet fields: {fields}")
        return [dict(zip(data.columns, row, strict=True)) for row in data.fetchall()]


def differences(got, want):
    errors = {}
    for field, value in want.items():
        if (
            isinstance(value, float)
            and "timestamp" not in field
            and isclose(value, got[field], rel_tol=1e-11, abs_tol=1e-10)
        ):
            continue
        if value != got[field]:
            errors[field] = (got[field], value)
    return errors
