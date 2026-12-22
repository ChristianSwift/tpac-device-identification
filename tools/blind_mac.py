"""Read MACs or MA-L prefixes on stdin. Never retain or echo device suffixes."""
import json
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "tests/compat"), str(root / "tpac-device-identification/files/usr/lib")]
from tpac_identification import DEFAULTS
from tpac_identification.database import Database
from tpac_identification.engine import classify


def predict(db, line):
    value = re.sub(r"[:. -]", "", line.strip().lower())
    if not re.fullmatch(r"[0-9a-f]{6}(?:[0-9a-f]{6})?", value) or int(value[:2], 16) & 1 or not int(value, 16):
        return {"error": "invalid or multicast"}
    prefix = ":".join(value[i:i+2] for i in (0, 2, 4))
    result = classify(db, prefix + ":00:00:01", {}, {}, DEFAULTS)
    return dict(prefix=prefix, **{k: result[k] for k in
                ("private_mac", "nic_vendor", "brand", "model", "type", "os", "confidence")})


if __name__ == "__main__":
    db = Database()
    try:
        for i, line in enumerate(sys.stdin, 1):
            print(json.dumps(dict(index=i, version=db.version, **predict(db, line)), ensure_ascii=False), flush=True)
    finally:
        db.close()
