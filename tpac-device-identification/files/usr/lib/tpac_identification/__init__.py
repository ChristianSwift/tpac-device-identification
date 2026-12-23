"""Single-writer local identification worker, loaded only from the optional IPK."""
from __future__ import annotations

import logging
from pathlib import Path
import queue
import re
import threading
import time

from tpac.identification import device_key
from tpac.persist import atomic_write_json
from .database import Library, stage
from .engine import capabilities, classify, clean, summary, valid_mac, validate_edit
from .history import History, MAX_CLIENTS, read_object
from .sources import Sources

API_VERSION = 1
LOG = logging.getLogger("tpac.identification")
PERIOD = 15
DEFAULTS = dict(enabled=True, oui=True, hostname=True, option60=True, option55=True,
                mdns=False, ssdp=False, auto_update=False, retention_days=30, interface="br-lan", channel="stable")


def settings_for(current, patch):
    if not isinstance(patch, dict) or set(patch) - set(DEFAULTS):
        raise ValueError("Invalid settings")
    for key, value in patch.items():
        if key == "interface":
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,14}", value):
                raise ValueError("Invalid interface")
        elif key == "channel":
            if value not in ("stable", "preview"):
                raise ValueError("Invalid database channel")
        elif key == "retention_days":
            if type(value) is not int or not 1 <= value <= 365:
                raise ValueError("Invalid retention")
        elif type(value) is not bool:
            raise ValueError("Invalid switch")
    return {**current, **patch}


def online_clients(devices):
    found = {}
    for d in devices:
        if d.get("status") != "adopted" or not d.get("connected"):
            continue
        for client in d.get("stations") or ():
            mac = (client.get("mac") or "").lower()
            if not valid_mac(mac) or mac in found:
                continue
            found[mac] = dict(client, mac=mac, ap=d.get("identity") or d.get("base_mac"),
                              ap_alias=d.get("alias", ""), ap_model=d.get("model"))
            if client.get("ip") and not client.get("ip_source"):
                found[mac]["ip_source"] = "ap"
    return found


class Worker:
    def __init__(self, bridge, sources=None, bundled=None):
        self.bridge = bridge
        self.controller = bridge.controller
        self.root = Path(bridge.root) / "identification"
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.settings_path = self.root / "settings.json"
        self.manual_path = self.root / "overrides.json"
        self.settings = dict(DEFAULTS, interface=bridge.interface)
        try:
            self.settings = settings_for(self.settings, read_object(self.settings_path, 4096))
        except (ValueError, RecursionError):
            self.settings["enabled"] = False
            LOG.warning("Invalid identification settings, keeping collectors disabled")
        manual = read_object(self.manual_path, 2 * 1024 * 1024)
        self.manual = {mac: validate_edit(patch) for mac, patch in manual.items() if valid_mac(mac)}
        # Keep links separate so downgrades can still read overrides.json.
        self.links_path = self.root / "profiles.json"
        self.links = {}
        try:
            raw = read_object(self.links_path, 1024 * 1024)
            self.links = {k: v for k, v in raw.items() if valid_mac(k) and isinstance(v, str)
                          and v and clean(v, 48) == v}
        except (ValueError, RecursionError):
            LOG.warning("Ignoring malformed device profile links")
        self.history = History(self.root)
        self.sources = sources or Sources()
        self.library = Library(self.root, bundled) if bundled else Library(self.root)
        self.cache = {}
        self.last_refresh, self.last_update = -100, -100
        self.update_result = queue.Queue(maxsize=1)
        self.updating, self.update_status = False, None
        # Persist the attempt time, so a reboot cannot cause an update loop.
        self.checked_path = self.root / "checked.json"
        try:
            checked = int(read_object(self.checked_path, 256).get("time", 0))
        except (ValueError, TypeError, OSError):
            checked = 0
        self.next_update = time.monotonic() + max(300, min(604800, checked + 604800 - time.time()))
        self.last_snapshot = {}

    def status(self):
        lib = self.library
        return dict(installed=True, engine_version="0.3.0-1", api_version=API_VERSION, active=bool(self.settings["enabled"] and lib.db),
                    settings=self.settings.copy(), sources=dict(self.sources.available),
                    source_errors=dict(self.sources.errors), error=lib.warning,
                    version=lib.db.version if lib.db else None, prefixes=lib.db.count if lib.db else 0,
                    ap_models=len(lib.db.catalog) if lib.db else 0,
                    updated_at=lib.updated, database=lib.current, can_rollback=bool(lib.previous),
                    updating=self.updating, update_status=self.update_status)

    def publish(self, data):
        data["status"] = self.status()
        self.last_snapshot = data
        if not self.bridge.stop.is_set():
            self.bridge.publish(data)

    def refresh(self, now=None):
        now = int(time.time()) if now is None else now
        if self.library.changed():
            db = self.library.db
            if db:
                db.close()
            self.library = Library(self.root, self.library.paths["builtin"])
            self.cache.clear()
        lib, settings = self.library, self.settings
        active = bool(settings["enabled"] and lib.db)
        self.sources.configure(dict(settings, enabled=active))
        changes = self.controller.events(since=self.history.cursor)
        if not active:
            self.history.cursor = changes["last"]
            self.history.prune(now, settings["retention_days"])
            self.history.flush(now)
            self.cache.clear()
            self.publish({})
            return
        devices = self.controller.devices()
        clients = online_clients(devices)
        signals = self.sources.gather(clients, settings, now)
        self.history.update(clients, signals, changes, now, settings["retention_days"])
        self.history.flush(now)
        details, summaries, offline, caps, cache = {}, {}, {}, {}, {}
        for mac, record in self.history.records.items():
            info, manual = record["signals"], self.manual.get(mac, {})
            previous = self.cache.get(mac)
            if previous and previous[:2] == (info, manual):
                detail = previous[2]
            else:
                detail = classify(lib.db, mac, info, manual, settings)
            cache[mac] = (info, manual, detail)
            profile = self.links.get(mac, "")
            details[mac] = dict(detail, profile=profile)
            summaries[mac] = summary(detail)
            if profile:
                summaries[mac]["profile"] = profile
            if mac not in clients:
                offline[mac] = {k: v for k, v in record.items() if k != "signals"}
        for device in devices:
            identity = device.get("identity") or device.get("base_mac")
            if identity:
                caps[identity] = (device_key(device), capabilities(lib.db, device))
        self.cache = cache
        self.publish(dict(details=details, summaries=summaries, offline=offline,
                          history=self.history.grouped(), caps=caps))
        if settings["auto_update"] and not self.updating and time.monotonic() >= self.next_update:
            try:
                self.start_update(False)
            except OSError:
                self.next_update = time.monotonic() + 86400
                self.update_status = "failed"

    def start_update(self, local):
        if self.updating:
            return False
        if time.monotonic() - self.last_update < 30:
            raise ValueError("Update rate limited")
        if not local:
            atomic_write_json(self.checked_path, {"time": int(time.time())})
        self.updating, self.update_status = True, "pending"
        self.last_update = time.monotonic()
        self.next_update = self.last_update + 7 * 86400

        channel = self.settings["channel"]

        def download():
            try:
                path = stage(self.root, local, channel)
            except Exception:
                self.update_result.put(None)
                return
            if self.bridge.stop.is_set():
                path.unlink(missing_ok=True)
            else:
                self.update_result.put(path)

        threading.Thread(target=download, name="tpac-db", daemon=True).start()
        self.publish(dict(self.last_snapshot))
        return True

    def finish_update(self):
        if not self.updating or self.update_result.empty():
            return False
        path = self.update_result.get_nowait()
        self.updating = False
        try:
            if not path or not self.settings["enabled"]:
                raise ValueError("No update")
            changed = self.library.install(path)
            self.update_status = "updated" if changed else "current"
            self.cache.clear()
        except (OSError, ValueError):
            self.update_status = "failed"
        finally:
            if path:
                path.unlink(missing_ok=True)
        return True

    def command(self, action, data):
        if action == "settings":
            configured = settings_for(self.settings, data)
            if self.updating and configured["channel"] != self.settings["channel"]:
                raise ValueError("Update pending")
            atomic_write_json(self.settings_path, configured)
            self.settings = configured
            self.cache.clear()
            self.history.prune(int(time.time()), configured["retention_days"])
            self.history.flush(int(time.time()), True)
        elif action == "rollback":
            if self.updating:
                raise ValueError("Update pending")
            self.library.rollback()
            self.update_status = "rolled_back"
            self.cache.clear()
        elif not self.settings["enabled"]:
            return 503, "disabled"
        elif action == "update":
            if data.get("source", "remote") not in ("remote", "local"):
                raise ValueError("Invalid source")
            return 202, {"ok": True, "queued": self.start_update(data.get("source") == "local")}
        elif not self.library.db:
            return 503, "invalid_database"
        elif action in ("edit", "reset"):
            mac = data.get("mac")
            if not valid_mac(mac):
                raise ValueError("Invalid MAC")
            patch = data.get("fields")
            if action == "edit" and isinstance(patch, dict) and set(patch) == {"profile"}:
                label = patch["profile"]
                if not isinstance(label, str) or clean(label, 48) != label:
                    raise ValueError("Invalid device profile")
                if mac not in self.history.records and mac not in self.links:
                    return 404, "not_found"
                links = self.links.copy()
                if label:
                    links[mac] = label
                else:
                    links.pop(mac, None)
                if len(links) > MAX_CLIENTS * 2:
                    raise ValueError("Profile limit")
                if links != self.links:
                    atomic_write_json(self.links_path, links)
                    self.links = links
                    self.refresh()
                return 200, {"ok": True}
            current = self.manual.copy()
            fields = current.pop(mac, {}).copy()
            if action == "edit":
                if mac not in self.history.records and not fields:
                    return 404, "not_found"
                fields.update(validate_edit(data["fields"]))
                fields = {k: v for k, v in fields.items() if v}
                if fields:
                    current[mac] = fields
            if len(current) > MAX_CLIENTS * 2:
                raise ValueError("Override limit")
            if self.manual != current:
                atomic_write_json(self.manual_path, current)
                self.manual = current
        elif action == "clear":
            self.sources.close()
            self.history.clear_signals()
            self.history.flush(int(time.time()), True)
            self.cache.clear()
        elif action == "refresh":
            if time.monotonic() - self.last_refresh < 10:
                return 202, {"ok": True, "queued": False}
            self.last_refresh = time.monotonic()
            self.cache.clear()
        else:
            raise ValueError("Invalid command")
        self.refresh()
        return 200, {"ok": True}

    def close(self):
        self.sources.close()
        if self.library.db:
            self.library.db.close()
        self.history.flush(int(time.time()), True)


def run(bridge):
    worker = Worker(bridge)
    due = 0
    try:
        while not bridge.stop.is_set():
            if worker.finish_update() or time.monotonic() >= due:
                worker.refresh()
                due = time.monotonic() + PERIOD
            worker.sources.receive()
            try:
                action, data, deadline, reply = bridge.commands.get(timeout=0.5 if worker.sources.sockets else 1)
            except queue.Empty:
                continue
            try:
                if bridge.stop.is_set() or deadline < time.monotonic():
                    result = 503, "busy"
                else:
                    result = worker.command(action, data)
            except ValueError:
                result = 400, "bad_request"
            except OSError:
                result = 503, "storage_error"
            reply.put_nowait(result)
    finally:
        worker.close()
