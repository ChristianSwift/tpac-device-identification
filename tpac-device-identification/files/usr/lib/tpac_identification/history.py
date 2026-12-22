"""Bounded offline snapshots; only the background worker changes this store."""
from __future__ import annotations

import json
from collections import deque

from tpac.event_history import entry
from tpac.persist import atomic_write_json
from .engine import valid_mac

MAX_CLIENTS = 512
MAX_EVENTS = 1024
FLUSH_INTERVAL = 15 * 60
CLIENT_EVENTS = ("client_connect", "client_roam", "sta_disassoc")
NETWORK = ("ap", "ap_alias", "ap_model", "ip", "ip_source", "ssid", "vlan", "radio", "rssi", "since", "first_seen")


def read_object(path, limit):
    if not path.is_file():
        return {}
    if path.stat().st_size > limit:
        raise ValueError("State exceeds limit")
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict):
        raise ValueError("Invalid state structure")
    return data


class History:
    def __init__(self, root):
        self.path = root / "history.json"
        self.records, self.events = {}, deque(maxlen=MAX_EVENTS)
        self.dirty, self.last_flush, self.cursor = False, 0, 0
        self.pending_seen = False
        self.online = set()
        try:
            raw = read_object(self.path, 4 * 1024 * 1024)
            for mac, item in raw.get("records", {}).items():
                if not (valid_mac(mac) and isinstance(item, dict) and type(item.get("last_seen")) is int):
                    continue
                signals = item.get("signals", {})
                if not isinstance(signals, dict) or not all(isinstance(v, dict) for v in signals.values()):
                    continue
                item["signals"] = signals
                self.records[mac] = item
            for item in raw.get("events", []):
                row = entry(item)
                if row and row["event"] in CLIENT_EVENTS and valid_mac(row["identity"]):
                    self.events.append(row)
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            self.records.clear()
            self.events.clear()

    def update(self, clients, signals, changes, now, days):
        if len(clients) > MAX_CLIENTS:
            # Keep tracking the same connected clients even if AP enumeration
            # order changes. Adding and immediately pruning the overflow each
            # cycle would keep marking otherwise unchanged history as dirty.
            tracked = self.records.keys() & clients.keys()
            for mac in clients:
                if len(tracked) >= MAX_CLIENTS:
                    break
                tracked.add(mac)
            clients = {mac: row for mac, row in clients.items() if mac in tracked}
        # An opkg reinstall can attach to the same controller and replay the
        # in-process ring. Preserve the durable record, not a second copy.
        if self.online - clients.keys():
            self.dirty = True
        self.online = set(clients)
        seen = {(e["identity"], e["event"], e["timestamp"], e["data"].get("ap"))
                for e in self.events} if not self.cursor else set()
        for event in changes["events"]:
            row = entry(event)
            if not row or row["event"] not in CLIENT_EVENTS:
                continue
            mac, stamp, data = row["identity"].lower(), row["timestamp"], row["data"]
            if not valid_mac(mac) or (mac, row["event"], stamp, data.get("ap")) in seen:
                continue
            row["identity"] = mac
            previous = self.records.get(mac, {})
            if row["event"] == "sta_disassoc":
                for key in ("ssid", "radio"):
                    if data.get(key) is None and previous.get(key) is not None:
                        data[key] = previous[key]
            self.events.append(row)
            if stamp >= previous.get("last_seen", 0) or row["event"] == "sta_disassoc":
                self.records[mac] = {**previous, **{k: v for k, v in data.items() if k in NETWORK},
                                     "last_seen": stamp, "signals": previous.get("signals", {})}
            self.dirty = True
        self.cursor = changes["last"]
        for mac, client in clients.items():
            network = {k: client[k] for k in NETWORK if client.get(k) is not None}
            sample = dict(**network, last_seen=now, signals=signals.get(mac, {}))
            previous = self.records.get(mac)
            if not previous or previous.get("signals") != sample["signals"] or any(
                    previous.get(k) != sample.get(k) for k in NETWORK if k != "rssi"):
                self.dirty = True
            elif previous["last_seen"] != now:
                self.pending_seen = True
            self.records[mac] = sample
        self.prune(now, days, clients)

    def prune(self, now, days, clients=()):
        cutoff = now - days * 86400
        keep = sorted((mac for mac, item in self.records.items() if item["last_seen"] >= cutoff or mac in clients),
                      key=lambda mac: (mac in clients, self.records[mac]["last_seen"]), reverse=True)[:MAX_CLIENTS]
        if len(keep) < len(self.records):
            self.records = {mac: self.records[mac] for mac in keep}
            self.dirty = True
        rows = [e for e in self.events if e["identity"] in self.records and e["timestamp"] >= cutoff]
        if len(rows) != len(self.events):
            self.events = deque(rows, maxlen=MAX_EVENTS)
            self.dirty = True

    def grouped(self):
        groups = {}
        for event in reversed(self.events):
            bucket = groups.setdefault(event["identity"], [])
            if len(bucket) < 64:
                bucket.append(event)
        return groups

    def clear_signals(self):
        for record in self.records.values():
            record["signals"] = {}
        self.dirty = True

    def flush(self, now, force=False):
        # Advancing the clock alone never triggers periodic flash writes.
        # On an explicit save or orderly shutdown, keep the latest timestamp.
        if (self.dirty and (force or now - self.last_flush >= FLUSH_INTERVAL)) or (force and self.pending_seen):
            atomic_write_json(self.path, {"records": self.records, "events": list(self.events)})
            self.last_flush, self.dirty, self.pending_seen = now, False, False
