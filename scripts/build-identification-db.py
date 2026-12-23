#!/usr/bin/env python3
"""Compile IEEE MA-L CSV + declarative rules into a stable, seekable DB."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "tpac-device-identification"
sys.path[:0] = [str(PACKAGE / "files/usr/lib"), str(ROOT / "tests/compat")]
from tpac_identification.database import BUNDLED, Database, ENTRY, HEADER, MAGIC, validate


def compile_db(csv_path, rules, output):
    data = json.loads(rules.read_bytes())
    data["ap_catalog"] = json.loads(rules.with_name("ap-catalog.json").read_bytes())
    data["hardware_limits"] = json.loads(rules.with_name("hardware-limits.json").read_bytes())
    validate(data)
    if csv_path.suffix == ".db":
        # Retain the exact audited OUI table during a metadata-only refresh.
        old = Database(csv_path)
        try:
            data["oui_sha256"] = old.meta["oui_sha256"]
            save(data, old.count, csv_path.read_bytes()[old.start:], output)
        finally:
            old.close()
        return
    data["oui_sha256"] = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    mapping, ambiguous = {}, set()
    with csv_path.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            key = bytes.fromhex(row["Assignment"])
            name = " ".join(row["Organization Name"].split())
            vendor = "".join(c for c in name if c.isprintable()).strip().encode()
            if len(key) != 3 or key[0] & 3 or not vendor or vendor.lower() in (b"private", b"ieee registration authority"):
                continue
            if key in mapping and mapping[key] != vendor:
                ambiguous.add(key)
            mapping[key] = vendor
    for key in ambiguous:
        del mapping[key]
    if len(mapping) < 30000:
        raise ValueError("Incomplete MA-L CSV")
    index, names, offsets = bytearray(), bytearray(), {}
    for key, vendor in sorted(mapping.items()):
        if vendor not in offsets:
            offsets[vendor] = len(names)
            names.extend(vendor)
        index += ENTRY.pack(key, offsets[vendor], len(vendor))
    save(data, len(mapping), index + names, output)


def save(data, count, table, output):
    meta = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    payload = meta + table
    digest = hashlib.sha256(struct.pack(">II", len(meta), count) + payload).digest()
    tmp = output.with_suffix(".new")
    tmp.write_bytes(HEADER.pack(MAGIC, digest, len(meta), count) + payload)
    db = Database(tmp)
    db.close()
    tmp.replace(output)
    print(db.version, db.count, output.stat().st_size, data["oui_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--rules", type=Path, default=PACKAGE / "data/rules.json")
    parser.add_argument("--output", type=Path, default=BUNDLED)
    args = parser.parse_args()
    compile_db(args.csv, args.rules, args.output)
