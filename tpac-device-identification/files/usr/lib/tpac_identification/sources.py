"""Read lease facts and opt-in local announcements. No probes or URL fetches."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import socket
import struct
import time

from .engine import clean, valid_mac


def dhcp_leases(path, now):
    leases = {}
    try:
        with path.open("rb") as f:
            for line in f.read(512 * 1024).decode(errors="replace").splitlines():
                fields = line.split()
                if len(fields) < 4:
                    continue
                expiry, mac, ip, name = fields[:4]
                mac = mac.lower()
                if not valid_mac(mac) or not expiry.isdecimal() or len(expiry) > 16:
                    continue
                if int(expiry) and int(expiry) <= now:
                    continue
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    continue
                leases.setdefault(mac, {})[ip] = clean(name) if name != "*" else ""
    except OSError:
        pass
    return leases


def dns_name(data, start):
    """Decode a DNS name with bounded label count and compression hops."""
    labels, seen, end = [], set(), None
    pos = start
    for _ in range(48):
        if pos in seen or pos >= len(data):
            raise ValueError("Invalid DNS name")
        seen.add(pos)
        n = data[pos]
        pos += 1
        if not n:
            return ".".join(labels)[:255], end or pos
        if n >= 192:
            end = end or pos + 1
            pos = ((n & 63) << 8) | data[pos]
        elif n <= 63 and pos + n <= len(data):
            labels.append(data[pos:pos+n].decode("utf-8", "replace"))
            pos += n
        else:
            raise ValueError("Invalid DNS label")
    raise ValueError("DNS hop limit")


def mdns(data, address):
    _, flags, questions, answers, auth, extra = struct.unpack_from("!6H", data)
    if not flags & 0x8000 or questions > 16 or answers + auth + extra > 64:
        return {}
    pos, info, services = 12, {}, []
    for _ in range(questions):
        _, pos = dns_name(data, pos)
        pos += 4
    for _ in range(answers + auth + extra):
        name, pos = dns_name(data, pos)
        kind, cls, ttl, size = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        end = pos + size
        if end > len(data):
            return {}
        if ttl and cls & 0x7fff == 1 and name.lower().endswith(".local"):
            if kind == 1 and size == 4 and socket.inet_ntoa(data[pos:end]) == address:
                info["name"] = clean(name[:-6])
            elif kind in (12, 16, 33) and "._" in name:
                base, _, service = name.partition("._")
                services.append(("_" + service if not base.startswith("_") else name)[:72])
                if not base.startswith("_"):
                    info.setdefault("name", clean(base))
                if kind == 16:
                    while pos < end:
                        length = data[pos]
                        pos += 1
                        if pos + length > end:
                            return {}
                        key, _, value = data[pos:pos+length].decode(errors="replace").partition("=")
                        pos += length
                        key = key.lower()
                        if key in ("model", "md", "am", "ty") and value:
                            info["model"] = clean(value)
                        elif key in ("manufacturer", "mfg") and value:
                            info["brand"] = clean(value)
                        elif key == "fn" and value:
                            info["name"] = clean(value)
        pos = end
    if services:
        info["service"] = clean(" ".join(services), 160)
    return info


def ssdp(data, address):
    # Never follow LOCATION or other device-provided URLs.
    lines = data.decode("utf-8", "replace").splitlines()
    if not lines or lines[0].strip().upper() not in ("NOTIFY * HTTP/1.1", "HTTP/1.1 200 OK"):
        return {}
    fields = {}
    for line in lines[1:40]:
        key, _, value = line.partition(":")
        fields[key.lower()] = clean(value, 160)
    if fields.get("nts") == "ssdp:byebye":
        return {}
    return {key: fields[field] for key, field in
            (("service", "nt" if "nt" in fields else "st"), ("vendor", "server"),
             ("name", "friendlyname"), ("brand", "manufacturer"), ("model", "modelname"))
            if fields.get(field)}


GROUPS = {"mdns": ("224.0.0.251", 5353, mdns), "ssdp": ("239.255.255.250", 1900, ssdp)}


def listen(name, interface):
    group, port, _ = GROUPS[name]
    index = socket.if_nametoindex(interface)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        sock.bind((group, port))
        membership = struct.pack("=4s4si", socket.inet_aton(group), bytes(4), index)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        sock.setblocking(False)
        return sock
    except Exception:
        sock.close()
        raise


class Sources:
    def __init__(self, runtime=Path("/var/run/tpac-identification"), leases=Path("/tmp/dhcp.leases")):
        self.runtime, self.leases = runtime, leases
        self.sockets, self.observed, self.owners, self.errors = {}, {}, {}, {}
        self.interface, self.hook = "", None
        self.available = {}

    def configure(self, settings):
        interface = settings["interface"]
        enabled = settings["enabled"]
        if not enabled:
            self.owners.clear()
            self.available.clear()
        for name in GROUPS:
            active = enabled and settings[name]
            if not active or interface != self.interface:
                if name in self.sockets:
                    self.sockets.pop(name).close()
                self.observed.pop(name, None)
                self.errors.pop(name, None)
            if active and name not in self.sockets:
                try:
                    self.sockets[name] = listen(name, interface)
                    self.errors.pop(name, None)
                except (OSError, AttributeError):
                    self.errors[name] = "listen_failed"
        self.interface = interface
        hook = "%d %d\n" % (settings["option60"], settings["option55"]) if enabled and (
            settings["option60"] or settings["option55"]) else ""
        if hook != self.hook or (hook and not (self.runtime / "enabled").is_file()):
            self.clear_hook()
            if hook:
                self.runtime.mkdir(mode=0o700, exist_ok=True)
                (self.runtime / "enabled").write_text(hook)
            self.hook = hook

    def clear_hook(self):
        if self.runtime.is_dir():
            for path in self.runtime.iterdir():
                if valid_mac(path.name) or path.name == "enabled" or path.name.startswith(".lease."):
                    path.unlink(missing_ok=True)
            try:
                self.runtime.rmdir()
            except OSError:
                pass
        self.hook = ""

    def close(self):
        for sock in self.sockets.values():
            sock.close()
        self.sockets.clear()
        self.observed.clear()
        self.owners.clear()
        self.clear_hook()

    def receive(self):
        for name, sock in list(self.sockets.items()):
            for _ in range(32):
                try:
                    data, (ip, _) = sock.recvfrom(8193)
                    mac = self.owners.get(ip)
                    if not mac or len(data) > 8192:
                        continue
                    info = GROUPS[name][2](data, ip)
                    if info:
                        self.observed.setdefault(name, {})[mac] = (ip, time.monotonic() + 900, info)
                except BlockingIOError:
                    break
                except (ValueError, IndexError, struct.error):
                    continue
                except OSError:
                    self.sockets.pop(name).close()
                    self.errors[name] = "listen_failed"
                    break

    def gather(self, clients, settings, now):
        leases = dhcp_leases(self.leases, now) if any(settings[k] for k in
                    ("hostname", "option55", "option60", "mdns", "ssdp")) else {}
        current, owners = {}, {}
        have = {"hostname": self.leases.is_file(), "option60": False, "option55": False}
        for mac, client in clients.items():
            info = current[mac] = {}
            addresses = leases.get(mac, {})
            ip = client.get("ip") or (next(iter(addresses)) if len(addresses) == 1 else None)
            if not ip:
                continue
            owners[ip] = mac if ip not in owners else None
            if settings["hostname"] and addresses.get(ip):
                info["hostname"] = {"name": addresses[ip]}
            if not self.hook or not valid_mac(mac):
                continue
            try:
                path = self.runtime / mac
                if path.stat().st_mtime < now - 86400 or path.stat().st_size > 2048:
                    continue
                row = json.loads(path.read_bytes())
                if not isinstance(row, dict) or row.get("ip") != ip:
                    continue
                vendor = clean(row.get("vendor"), 160)
                pattern = clean(row.get("pattern"), 320).replace(" ", "")
                if vendor and settings["option60"]:
                    info["option60"] = {"vendor": vendor}
                    have["option60"] = True
                if settings["option55"] and re.fullmatch(r"\d{1,3}(,\d{1,3}){1,100}", pattern):
                    info["option55"] = {"pattern": pattern}
                    have["option55"] = True
            except (OSError, ValueError, RecursionError):
                pass
        if self.hook:
            for path in self.runtime.iterdir():
                if valid_mac(path.name):
                    try:
                        if path.stat().st_mtime < now - 86400:
                            path.unlink(missing_ok=True)
                    except OSError:
                        pass
        self.owners = owners
        for name in GROUPS:
            have[name] = name in self.sockets
            records = self.observed.get(name, {})
            for mac, (ip, expires, info) in list(records.items()):
                if owners.get(ip) != mac or expires < time.monotonic() or not settings[name]:
                    del records[mac]
                else:
                    current[mac][name] = info
        self.available = have
        return current
