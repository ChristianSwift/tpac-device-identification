"""Bounded, display-only history. Never expose raw journal or DTLS diagnostics."""
from collections import deque
from datetime import datetime
import json
from pathlib import Path
import re

LIMIT = 500
# Read only the tail, even on devices with multi-megabyte rotated journals.
TAIL_BYTES = 512 * 1024
_FIELDS = {
    "ap_model": ("model",),
    "client_connect": ("ap", "ssid", "radio"),
    "client_roam": ("ap", "previous_ap", "ssid", "radio"),
    "client_ip": ("ap", "ip"),
    "sta_disassoc": ("ap", "ssid", "radio"),
    "led_changed": ("to",),
    "config_timeout": ("transaction", "tries"),
    "config_failed": ("transaction", "code"),
    "port_failed": ("code",),
    "wlan_sent": ("ssid", "slot", "operation"),
    "wlan_succeeded": ("ssid", "slot", "operation"),
    "wlan_failed": ("ssid", "slot", "operation", "result_code"),
    "upgrade_reset_answered": ("result_code",),
}


def entry(row):
    if not isinstance(row, dict):
        return None
    kind, identity, stamp = (row.get(k) for k in ("event", "identity", "time"))
    if not (isinstance(kind, str) and re.fullmatch(r"[a-z0-9_]{1,64}", kind)
            and isinstance(identity, str) and len(identity) <= 128
            and isinstance(stamp, str) and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", stamp)):
        return None
    source = row.get("data")
    source = source if isinstance(source, dict) else {}
    data = {k: source[k] for k in _FIELDS.get(kind, ())
            if type(source.get(k)) is int or isinstance(source.get(k), str) and len(source[k]) <= 128}
    if kind == "config_failed" and row.get("title") == "Dual-band radio verification failed":
        data["radio_check"] = True
    # Old journals stored a local wall clock only. Prefer the recorded Unix
    # timestamp when available, even if the controller timezone has changed.
    try:
        wall = datetime.fromisoformat(stamp)
        epoch = row.get("timestamp")
        if type(epoch) is not int or not 0 <= epoch < 253402300800:
            epoch = int(wall.timestamp())
    except (ValueError, OSError, OverflowError):
        return None
    return {"time": stamp, "timestamp": epoch, "identity": identity, "event": kind, "data": data}


def restore(state: Path | None):
    rows = deque(maxlen=LIMIT)
    if state is None:
        return rows
    for name in ("tpac-events.jsonl", "tpac-events.jsonl.1"):
        try:
            with (state / name).open("rb") as stream:
                size = stream.seek(0, 2)
                stream.seek(max(0, size - TAIL_BYTES))
                if size > TAIL_BYTES:
                    stream.readline(TAIL_BYTES)
                lines = stream.read(TAIL_BYTES).splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            if len(line) > 16384:
                continue
            try:
                event = entry(json.loads(line))
            except (ValueError, RecursionError):
                continue
            if event:
                rows.appendleft(event)
            if len(rows) == LIMIT:
                return rows
    return rows
