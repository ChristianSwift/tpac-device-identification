"""Optional worker boundary. Control and ordinary reads never wait on the extension."""
from __future__ import annotations

import importlib
import logging
from pathlib import Path
import queue
import sys
import threading
import time

LOG = logging.getLogger("tpac.identification")
MODULE = "tpac_identification"
ENTRY = Path(__file__).resolve().parent.parent / MODULE / "__init__.py"


def device_key(d):
    # Invalidate on fresh JOIN data, before the next background tick.
    return tuple(str(d.get(key) or "") for key in ("model", "hardware", "firmware", "max_radios",
                                                   "radios_in_use", "channels", "slot_limit"))


class Identification:
    def __init__(self, controller, root, interface):
        self.controller, self.root, self.interface = controller, root, interface
        self.thread = None
        self.stop = threading.Event()
        self.commands = queue.Queue(maxsize=8)
        self.signature = None
        self.published = (0, {})
        self.retry = 0

    def publish(self, snapshot):
        self.published = (time.monotonic(), snapshot)

    def read(self):
        stamp, result = self.published
        if self.thread and time.monotonic() - stamp > 60:
            return {"status": {"installed": True, "active": False, "error": "timeout"}}
        return result

    def check(self):
        """Called by the daemon supervisor. No controller restart on opkg add/remove."""
        try:
            st = ENTRY.stat()
            sig = (st.st_ino, st.st_mtime_ns)
        except OSError:
            sig = None
        if sig == self.signature and (not sig or self.thread and self.thread.is_alive() and not self.stop.is_set()):
            return
        if sig != self.signature:
            self.retry = 0
        if sig and self.retry > time.monotonic():
            return
        if self.thread:
            self.stop.set()
            self.publish({})
            if self.thread.is_alive():
                return
            self.thread = None
            for name in list(sys.modules):
                if name == MODULE or name.startswith(MODULE + "."):
                    sys.modules.pop(name, None)
            importlib.invalidate_caches()
        self.signature = sig
        if not sig:
            return
        self.stop = threading.Event()
        self.commands = queue.Queue(maxsize=8)
        self.publish({"status": {"installed": True, "active": False, "error": "starting"}})
        self.thread = threading.Thread(target=self._run, name="tpac-id", daemon=True)
        try:
            self.thread.start()
        except RuntimeError:
            self.thread = None
            self.retry = time.monotonic() + 30
            self.publish({"status": {"installed": True, "active": False, "error": "unavailable"}})

    def _run(self):
        try:
            plugin = importlib.import_module(MODULE)
            plugin.run(self)
        except Exception:
            LOG.exception("Optional identification worker unavailable")
            self.publish({"status": {"installed": True, "active": False, "error": "unavailable"}})
            self.retry = time.monotonic() + 30

    def request(self, action, body):
        if not self.thread or not self.thread.is_alive() or self.stop.is_set():
            return 503, "unavailable"
        reply = queue.Queue(maxsize=1)
        try:
            self.commands.put_nowait((action, body, time.monotonic() + 3, reply))
            return reply.get(timeout=4)
        except (queue.Empty, queue.Full):
            return 503, "busy"

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=2)
        self.publish({})
