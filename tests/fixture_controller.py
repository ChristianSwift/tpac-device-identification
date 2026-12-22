"""Synthetic lab inventory for local tests. Never starts a CAPWAP listener."""
from __future__ import annotations

from pathlib import Path
import time


class Inventory:
    def __init__(self, size=8, now=None):
        self.now = int(time.time()) if now is None else now
        self.rows = []
        self.devices_data = []
        self.names = ["iPhone-Lab", "ThinkPad-T14", "DiskStation", "Aqara-Hub", "Android-TV",
                      "Desktop-Blue", "iPad-Office", "*", "Xiaomi-Pad", "TP-Link-Deco"]
        self.profiles = type("Profiles", (), {"list": lambda self: []})()
        self.last_request_at, self.counters = None, {}
        for i in range(2):
            self.devices_data.append(dict(
                identity=f"02:00:00:10:00:0{i}", base_mac=f"02:00:00:10:00:0{i}",
                model="TL-AP1308GI-PoE", hardware="2.0", firmware="1.0.2 Build 20180831 Rel.15" if not i else "other",
                alias=["Studio", "Office"][i], connected=True, status="adopted", source_ip=f"192.0.2.{i+1}",
                max_radios=2, radios_in_use=2, channels=[1, 6, 11, 36, 48], slot_limit=7,
                apply_slots={"radio1_wlan2": dict(ssid="Workshop", state="confirmed"),
                             "radio2_wlan1": dict(ssid="Studio 5G", state="confirmed")},
                assigned_slots=["radio1_wlan2", "radio2_wlan1"], assigned_vlans={"radio1_wlan2": 0, "radio2_wlan1": 208},
                apply_status="confirmed", port_vlan_supported=not i, stations=[]))
        for i in range(size):
            d = self.devices_data[i // 4 % 2]
            radio = 2 if not i % 3 else 1
            mac = ("02:00:00" if i % 2 == 0 else "00:1b:21") + f":aa:{i // 256:02x}:{i % 256:02x}"
            client = dict(mac=mac, radio=radio, ip=f"192.0.{2+i//230}.{10+i%230}", ip_source="ap",
                          ssid="Workshop" if radio == 1 else "Studio 5G", vlan=0 if radio == 1 else 208,
                          slot="radio1_wlan2" if radio == 1 else "radio2_wlan1", rssi=-39-i*7 % 46,
                          since=self.now-1200-i*301)
            d["stations"].append(client)
            self.record(mac, "client_connect", client["since"], ap=d["identity"], ssid=client["ssid"], radio=radio)

    def record(self, mac, kind, ts, **data):
        self.rows.append(dict(id=len(self.rows)+1, timestamp=ts, identity=mac, event=kind, data=data,
                              time=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))))

    def leases(self, path):
        Path(path).write_text("".join(
            "0 {mac} {ip} ".format(**client) + self.names[int(client["mac"][-2:], 16) % len(self.names)] + " *\n"
            for d in self.devices_data for client in d["stations"]))

    def devices(self, enrich=True):
        return [dict(d) for d in self.devices_data]

    def history(self, limit):
        return {"events": [dict(e) for e in self.rows[-limit:]]}

    def events(self, since=0):
        return {"events": [dict(e) for e in self.rows[since:]], "last": len(self.rows)}
