"""Versioned, non-executable data. Keep the prefix table on disk, not in RAM."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile
import time

from tpac.persist import atomic_write_json

MAGIC = b"TPAC-ID1"
HEADER = struct.Struct(">8s32sII")
ENTRY = struct.Struct(">3sIB")
LIMIT = 4 * 1024 * 1024
BUNDLED = Path(__file__).with_name("devices.db")
URL = ("https://raw.githubusercontent.com/ChristianSwift/tpac-device-identification/refs/heads/{branch}/"
       "tpac-device-identification/files/usr/lib/tpac_identification/devices.db")
TYPES = ("phone", "tablet", "computer", "network", "nas", "iot", "media", "printer", "other")
STATES = ("verified", "declared", "experimental", "unsupported", "unknown")


def require(condition):
    if not condition:
        raise ValueError("Invalid device database")


def validate(meta):
    require(isinstance(meta, dict) and re.fullmatch(r"\d{4}\.\d\d\.\d\d\.\d{1,5}", meta["version"]))
    # Reject invalid Unicode before it can reach the JSON response encoder.
    json.dumps(meta, ensure_ascii=False).encode("utf-8")
    require(isinstance(meta["rules"], list) and 0 < len(meta["rules"]) <= 512)
    exact = meta.get("exact_names", {})
    require(isinstance(exact, dict) and len(exact) <= 128)
    for token, rule in [*meta["rules"], *exact.items()]:
        require(isinstance(token, str) and 2 <= len(token) <= 64 and isinstance(rule, dict))
        require(set(rule) <= {"brand", "model", "type", "os"})
        require(all(isinstance(s, str) and 0 < len(s) <= 64 for s in rule.values()))
        require(rule.get("type", "other") in TYPES)
    require(isinstance(meta["fingerprints"], dict) and len(meta["fingerprints"]) <= 1024)
    for key, os_name in meta["fingerprints"].items():
        require(re.fullmatch(r"\d{1,3}(,\d{1,3}){1,100}", key) and isinstance(os_name, str) and len(os_name) <= 64)
    require(isinstance(meta["profiles"], list) and len(meta["profiles"]) <= 256)
    catalog = meta.get("ap_catalog", [])
    require(isinstance(catalog, list) and len(catalog) <= 1024)
    seen = set()
    per_model = {}
    for row in catalog:
        require(isinstance(row, dict) and set(row) <= {
            "id", "model", "scope", "wifi", "step_dbm", "features", "standards",
            "clients", "ssids", "capacity", "recommended", "load", "mbps", "width_mhz"})
        require(type(row["id"]) is int and 0 < row["id"] < 10000000 and row["id"] not in seen)
        seen.add(row["id"])
        name = row["model"]
        require(isinstance(name, str) and 1 <= len(name) <= 96 and name.isprintable())
        per_model[name.upper()] = per_model.get(name.upper(), 0) + 1
        require(per_model[name.upper()] <= 8 and row.get("scope", "FAT") in ("FIT", "FAT"))
        for field, maximum in (("wifi", 8), ("step_dbm", 10)):
            if field in row:
                require(type(row[field]) is int and 1 <= row[field] <= maximum)
        for field, allowed in (("features", {"reject","kick","limit","vlan","steering","roaming","tuning"}),
                               ("standards", {"a","b","g","n","ac","ax","be"})):
            vals = row.get(field, [])
            require(isinstance(vals, list) and len(vals) == len(set(vals)) and set(vals) <= allowed)
        for field in ("clients", "ssids", "capacity", "recommended", "load", "mbps", "width_mhz"):
            values = row.get(field, {})
            require(isinstance(values, dict))
            for band, n in values.items():
                require(re.fullmatch(r"total|(?:2[.]4|5|6)(?:-[12])?", band))
                if field == "width_mhz":
                    require(isinstance(n, list) and 1 <= len(n) <= 5 and
                            all(type(v) is int and v in (20,40,80,160,320) for v in n))
                else:
                    require(type(n) is int and 1 <= n <= (100000 if field == "mbps" else 4096))
    hardware = meta.get("hardware_limits", {})
    require(isinstance(hardware, dict) and len(hardware) <= 1024)
    for name, bands in hardware.items():
        require(isinstance(name, str) and name.isprintable() and re.fullmatch(r"[^@]{1,96}@[0-9.]{1,16}", name))
        require(isinstance(bands, dict) and bands and bands.keys() <= {"2.4", "5", "6"})
        for row in bands.values():
            require(isinstance(row, dict) and {"clients", "ssids", "power_dbm"} <= row.keys()
                    <= {"clients", "ssids", "power_dbm", "mutex_channel"})
            for field in ("clients", "ssids"):
                require(type(row[field]) is int and 1 <= row[field] <= 4096)
            power = row["power_dbm"]
            require(isinstance(power, list) and len(power) == 2 and all(type(v) is int for v in power)
                    and 0 <= power[0] <= power[1] <= 100)
            if "mutex_channel" in row:
                channels = row["mutex_channel"]
                require(isinstance(channels, list) and 1 <= len(channels) <= 233 and
                        all(type(v) is int and 1 <= v <= 233 for v in channels) and len(set(channels)) == len(channels))
    details = meta.get("ap_details", {})
    require(isinstance(details, dict) and details.keys() <= hardware.keys())
    for item in details.values():
        require(isinstance(item, dict))
        for field, value in item.items():
            if field in ("2.4", "5", "6"):
                require(isinstance(value, dict))
                for k, v in value.items():
                    require((k == "support_11ac" and type(v) is bool) or
                            (k in ("dft_tx_power","dft_bw_mode") and type(v) is int and 0 <= v <= 100))
            elif field == "ext_wire_phy":
                require(type(value) is int and 0 <= value <= 64)
            elif field in ("support_ap_trunk", "is_hd_ap"):
                require(type(value) is bool)
            else:
                require(field in ("linked_modify_2.4G","linked_modify_5.0G") and
                        isinstance(value, str) and re.fullmatch("[a-zA-Z0-9,]{1,256}", value))
    profiles = set()
    for p in meta["profiles"]:
        key = (p["model"], p["hardware"], p["firmware"])
        require(key not in profiles)
        profiles.add(key)
        require(all(isinstance(p[key], str) and 0 < len(p[key]) < 160
                    for key in ("model", "hardware", "firmware", "conditions", "verified_on")))
        require(isinstance(p["radios"], list) and 1 <= len(p["radios"]) <= 16)
        require(len({r["id"] for r in p["radios"]}) == len(p["radios"]))
        bounds = p.get("radio_limits", {})
        require(isinstance(bounds, dict) and bounds.keys() <= {str(r["id"]) for r in p["radios"]})
        for r in p["radios"]:
            require(set(r) == {"id", "band", "channel", "width", "mode"})
            require(all(type(r[key]) is int and 0 < r[key] <= 320 for key in ("id", "width", "channel")))
            require(all(isinstance(r[key], str) and len(r[key]) <= 64 for key in ("band", "mode")))
            limits = bounds.get(str(r["id"]), {})
            maxima = {"mode":13, "channel":233, "width":320, "power":100, "mutex_channel":233}
            require(isinstance(limits, dict) and limits.keys() <= maxima.keys())
            for field, values in limits.items():
                require(isinstance(values, list) and 1 <= len(values) <= 233)
                require(all(type(v) is int and int(field != "mode") <= v <= maxima[field] for v in values))
                require(len(values) == len(set(values)))
                if field == "width":
                    require(set(values) <= {20, 40, 80, 160, 320})
        for key, (state, value) in p["features"].items():
            require(key in {"wired_vlan", "wireless_vlan", "ports", "roaming", "band_steering"})
            require(state in STATES and isinstance(value, str) and len(value) <= 128)


class Database:
    """Only the worker thread uses the file descriptor."""
    def __init__(self, path=BUNDLED):
        self.path = Path(path)
        f = self.path.open("rb")
        try:
            st = os.fstat(f.fileno())
            self.signature = (st.st_ino, st.st_mtime_ns, st.st_size)
            require(HEADER.size < st.st_size <= LIMIT)
            magic, checksum, meta_size, self.count = HEADER.unpack(f.read(HEADER.size))
            require(magic == MAGIC and 0 < meta_size <= 128 * 1024 and 0 < self.count <= 200000)
            self.start = HEADER.size + meta_size
            self.names = self.start + self.count * ENTRY.size
            require(self.names < st.st_size)
            digest = hashlib.sha256(struct.pack(">II", meta_size, self.count))
            for block in iter(lambda: f.read(65536), b""):
                digest.update(block)
            require(digest.digest() == checksum)
            self.digest = checksum.hex()
            f.seek(HEADER.size)
            self.meta = json.loads(f.read(meta_size))
            validate(self.meta)
            self.version = self.meta["version"]
            self.catalog = {}
            for record in self.meta.get("ap_catalog", []):
                self.catalog.setdefault(record["model"].upper(), []).append(record)
            # The compiler appends names in order of first use. Validate each
            # UTF-8 string once, and only permit references to whole names.
            lengths = bytearray(st.st_size - self.names)
            prev, used = b"", 0
            for n in range(0, self.count, 2048):
                f.seek(self.start + n * ENTRY.size)
                block = f.read(min(self.count - n, 2048) * ENTRY.size)
                f.seek(self.names + used)
                for prefix, offset, size in ENTRY.iter_unpack(block):
                    require(prev < prefix and not prefix[0] & 3 and size and offset + size <= len(lengths))
                    if offset == used:
                        require(f.read(size).decode("utf-8").isprintable())
                        lengths[offset] = size
                        used += size
                    else:
                        require(lengths[offset] == size)
                    prev = prefix
            require(used == len(lengths))
            self.file = f
        except Exception as exc:
            f.close()
            raise ValueError("Invalid device database") from exc

    def close(self):
        self.file.close()

    def vendor(self, mac):
        key = bytes.fromhex(mac.replace(":", "")[:6])
        if key[0] & 3:
            return None
        lo, hi = 0, self.count
        while lo < hi:
            mid = (lo + hi) // 2
            self.file.seek(self.start + mid * ENTRY.size)
            prefix, offset, size = ENTRY.unpack(self.file.read(ENTRY.size))
            if key == prefix:
                self.file.seek(self.names + offset)
                return self.file.read(size).decode("utf-8")
            if key < prefix:
                hi = mid
            else:
                lo = mid + 1
        return None


def download(target, channel="stable"):
    """Only contact the fixed upstream over HTTPS. Never send station data."""
    import http.client
    from urllib.parse import urlsplit
    url = urlsplit(URL.format(branch={"stable": "main", "preview": "codex/0.3.0"}[channel]))
    conn = http.client.HTTPSConnection(url.hostname, timeout=12)
    try:
        conn.request("GET", url.path, headers={"User-Agent": "TPAC-database/1"})
        response = conn.getresponse()
        if response.status != 200:
            raise OSError("Download unavailable")
        total = 0
        deadline = time.monotonic() + 90
        while True:
            buf = response.read(65536)
            if not buf:
                break
            total += len(buf)
            require(total <= LIMIT and time.monotonic() < deadline)
            target.write(buf)
    finally:
        conn.close()


class Library:
    """Commit a validated slot by changing one small pointer atomically."""
    def __init__(self, root, bundled=BUNDLED):
        self.root = root
        self.paths = {"builtin": Path(bundled), **{k: root / (k + ".db") for k in ("a", "b", "c")}}
        self.pointer = root / "library.json"
        self.current, self.previous, self.updated, self.warning = "builtin", None, 0, None
        self.db = None
        if self.pointer.exists():
            try:
                require(self.pointer.stat().st_size <= 1024)
                cfg = json.loads(self.pointer.read_bytes())
                active, previous, updated = cfg["active"], cfg["previous"], int(cfg["updated"])
                require(active in self.paths and (previous is None or previous in self.paths) and active != previous)
                self.current, self.previous, self.updated = active, previous, updated
            except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
                self.warning = "invalid_database"
        for slot in dict.fromkeys((self.current, self.previous, "builtin")):
            if not slot:
                continue
            try:
                self.db = Database(self.paths[slot])
                if slot != self.current:
                    self.current, self.previous, self.updated = slot, None, 0
                break
            except (OSError, ValueError):
                self.warning = "invalid_database"

        # A package upgrade can make the builtin identical to the rollback
        # slot. Do not advertise a rollback that would change nothing.
        if self.db and self.previous:
            try:
                with self.paths[self.previous].open("rb") as previous:
                    header = previous.read(HEADER.size)
                if len(header) == HEADER.size and HEADER.unpack(header)[1].hex() == self.db.digest:
                    self.previous = None
            except OSError:
                self.previous = None

    def changed(self):
        try:
            st = self.paths[self.current].stat()
            return not self.db or self.db.signature != (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return self.db is not None

    def switch(self, slot):
        db = Database(self.paths[slot])
        stamp = int(time.time())
        previous = self.current if self.db else None
        try:
            atomic_write_json(self.pointer, {"active": slot, "previous": previous, "updated": stamp})
        except Exception:
            db.close()
            raise
        if self.db:
            self.db.close()
        self.previous, self.current, self.db = previous, slot, db
        self.updated, self.warning = stamp, None

    def install(self, staged):
        candidate = Database(staged)
        candidate.close()
        if self.db:
            if candidate.digest == self.db.digest:
                return False
            require(tuple(map(int, candidate.version.split("."))) > tuple(map(int, self.db.version.split("."))))
        # Never overwrite either pointer target before the new pointer is
        # durable. A failed commit must leave rollback intact as well.
        slot = next(k for k in ("a", "b", "c") if k not in (self.current, self.previous))
        obsolete = self.previous
        os.replace(staged, self.paths[slot])
        try:
            self.switch(slot)
        except Exception:
            self.paths[slot].unlink(missing_ok=True)
            raise
        if obsolete and obsolete != "builtin":
            try:
                self.paths[obsolete].unlink(missing_ok=True)
            except OSError:
                pass  # The unused slot will be overwritten by a later update.
        return True

    def rollback(self):
        if not self.previous:
            raise ValueError("No previous database")
        self.switch(self.previous)


def stage(root, local=False, channel="stable"):
    with tempfile.NamedTemporaryFile(dir=root, prefix=".update-", delete=False) as out:
        try:
            if local:
                path = root / "incoming.db"
                require(path.is_file() and not path.is_symlink() and path.stat().st_size <= LIMIT)
                with path.open("rb") as source:
                    for block in iter(lambda: source.read(65536), b""):
                        out.write(block)
            else:
                download(out, channel)
            out.flush()
            os.fsync(out.fileno())
        except Exception:
            Path(out.name).unlink(missing_ok=True)
            raise
        return Path(out.name)
