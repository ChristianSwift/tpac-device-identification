"""Offline tests of the installed optional boundary, persistence and API contract."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests/compat"), str(ROOT / "tpac-device-identification/files/usr/lib")]
from fixture_controller import Inventory
from tpac_identification import DEFAULTS, Worker, settings_for
from tpac_identification.database import BUNDLED, Database, HEADER, Library, MAGIC, download
from tpac_identification.engine import capabilities, classify, validate_edit, valid_mac
from tpac_identification.sources import Sources, dhcp_leases, mdns, dns_name, ssdp

MAC = "02:00:00:aa:00:00"
ADAPTER = "00:1b:21:aa:00:01"
PATH = f"/clients/{MAC}"
NOW = 1797900000


def newer(path, version="2026.12.22.2"):
    data = BUNDLED.read_bytes()
    magic, _, size, count = HEADER.unpack_from(data)
    meta = json.loads(data[HEADER.size:HEADER.size+size])
    meta["version"] = version
    meta = json.dumps(meta).encode()
    blob = meta + data[HEADER.size+size:]
    digest = hashlib.sha256(struct.pack(">II", len(meta), count) + blob).digest()
    path.write_bytes(HEADER.pack(magic, digest, len(meta), count) + blob)
    return path


class Rules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = Database()
        cls.addClassCleanup(cls.db.close)

    def test_db_reproducible_metadata_and_limits(self):
        source = json.loads((ROOT / "tpac-device-identification/data/rules.json").read_text())
        source["ap_catalog"] = json.loads((ROOT / "tpac-device-identification/data/ap-catalog.json").read_text())
        source["hardware_limits"] = json.loads((ROOT / "tpac-device-identification/data/hardware-limits.json").read_text())
        self.assertEqual(self.db.meta, dict(source, oui_sha256=self.db.meta["oui_sha256"]))
        self.assertGreater(self.db.count, 30000)
        self.assertLess(self.db.path.stat().st_size, 2_000_000)
        self.assertIn("Intel", self.db.vendor(ADAPTER))
        self.assertIsNone(self.db.vendor("02:1b:21:aa:00:01"))
        self.assertEqual(BUNDLED.read_bytes()[:8], MAGIC)

    def test_hardware_revision_is_exact_and_read_only(self):
        from tpac_identification.database import validate
        device = Inventory().devices()[0]
        result = capabilities(self.db, device)
        self.assertEqual(result["hardware_match"], "model")
        self.assertEqual(result["hardware_versions"], ["1.0"])
        self.assertEqual(result["resolved"]["5"]["ssids"], 8)
        self.assertEqual(result["sources"]["5"]["ssids"], "apdb")
        self.assertEqual(result["sources"]["5"]["channels"], "join")
        self.assertEqual(result["ap_details"]["ext_wire_phy"], 4)
        self.assertTrue(result["resolved"]["5"]["support_11ac"])
        from tpac_identification.engine import common
        self.assertEqual(common([{"5":{"clients":32,"ssids":4}},{"5":{"clients":16,"ssids":4}}]),{"5":{"ssids":4}})
        cap = capabilities(self.db, dict(device, hardware="1.0"))
        self.assertFalse(cap["matched"] or cap["writable"])
        self.assertEqual(cap["hardware_limits"]["2.4"]["power_dbm"], [5, 22])
        self.assertEqual(cap["hardware_limits"]["5"]["power_dbm"], [5, 20])
        self.assertEqual(capabilities(self.db, dict(device, model="TL-AP300I-PoE",
                         hardware="1.1"))["hardware_limits"]["2.4"]["clients"], 32)
        data = json.loads(json.dumps(self.db.meta))
        data["hardware_limits"]["TL-AP1308GI-POE@1.0"]["5"]["power_dbm"] = [20, 5]
        with self.assertRaises(ValueError):
            validate(data)

    def test_offline_ac_exports(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        self.addCleanup(sys.path.pop, 0)
        from apdb_limits import compare
        def make(n):
            band = dict(max_stations=n, max_ssid=4, min_tx_power=5, max_tx_power=19, mutex_channel="1,11")
            return dict(ap_name="Test", models=[dict(hwver="1.0", radios={"2.4G":band})])
        base = {"TEST@1.0":{"2.4":dict(clients=32,ssids=4,power_dbm=[5,19],mutex_channel=[1,11])}}
        self.assertEqual(compare(dict(multi_ap_list=[make(32)]),base)["TEST@1.0"]["state"],"same")
        link = dict(fwid="ABCD",ap_index=1)
        data = dict(ap_item_list=[dict(id=9, ap_list=[make(32),make(16)],fwid_list=[link])])
        self.assertEqual(compare(data,base)["TEST@1.0"]["state"],"ambiguous")
        self.assertEqual(compare(data,base,"abcd")["TEST@1.0"]["state"],"changed")
        with self.assertRaises(ValueError):
            compare(data,base,"FFFF")
        link["ap_index"] = -1
        with self.assertRaises(ValueError):
            compare(data,base)

    def test_radio_limits(self):
        from tpac_identification.database import validate
        device = Inventory().devices()[0]
        cap = capabilities(self.db, device)
        self.assertEqual(cap["radios"][1]["limits"]["width"], [20,40,80])
        self.assertFalse(cap["writable"])
        for invalid in ({"mode":[True]}, {"width":[75]}, {"channel":[]},
                        {"power":[101]}, {"mutex_channel":[1,1]}, {"unknown":[1]}):
            data = json.loads(json.dumps(self.db.meta))
            data["profiles"][0]["radio_limits"]["1"] = invalid
            with self.assertRaises(ValueError):
                validate(data)

    def test_official_catalog_does_not_grant_writes(self):
        from tpac_identification.database import validate
        device = Inventory().devices()[0]
        spec, = capabilities(self.db, device)["specifications"]
        self.assertEqual(spec["id"],824)
        self.assertEqual(spec["scope"],"FAT")
        self.assertEqual(spec["clients"],{"2.4":100,"5":100})
        self.assertEqual(spec["ssids"],{"2.4":8,"5":8})
        self.assertGreaterEqual(len(self.db.catalog),277)
        mismatch = capabilities(self.db,dict(device,firmware="other"))
        self.assertFalse(mismatch["matched"] or mismatch["writable"])
        self.assertNotIn("specifications",capabilities(self.db,dict(device,model="TL-AP1308GI")))
        versions = capabilities(self.db,dict(device,model="tl-nxap6000-gp2"))["specifications"]
        self.assertEqual({r["ssids"]["5"] for r in versions},{8,16})
        for invalid in ([spec,spec],[dict(spec,clients={"5":True})],[dict(spec,id="http://example.org")],
                        [dict(spec,scope="unknown")],[dict(spec,ssids={"24":4})]):
            with self.assertRaises(ValueError):
                validate(dict(self.db.meta,ap_catalog=invalid))
        validate(dict(self.db.meta,ap_catalog=[]))

    def test_unknown_and_oui_never_claim_a_device_brand(self):
        result = classify(self.db, ADAPTER, {"option60":{"vendor":"android-dhcp-14"}}, {}, DEFAULTS)
        self.assertIn("Intel", result["nic_vendor"])
        self.assertIsNone(result["brand"])
        self.assertIsNone(result["model"])
        self.assertEqual((result["os"], result["confidence"]["os"]), ("Android", "medium"))
        with patch.object(self.db, "vendor", side_effect=AssertionError):
            out = classify(self.db, MAC, {}, {}, DEFAULTS)
            self.assertTrue(out["private_mac"])
            self.assertEqual(out["icon"], "other")
            self.assertFalse(out["sources"])
            self.assertFalse(classify(self.db, ADAPTER, {}, {}, dict(DEFAULTS, oui=False))["sources"])

    def test_corroboration_conflict_and_independent_fields(self):
        signals = {"hostname":{"name":"iPhone-Lab"},"mdns":{"name":"iPhone-Lab","model":"iPhone16,2"},
                   "option55":{"pattern":"1,3,6,15,31,33,43,44,46,47,119,121,249,252"}}
        out = classify(self.db, MAC, signals, {}, dict(DEFAULTS, mdns=True))
        self.assertEqual(out["brand"],"Apple")
        self.assertEqual(out["confidence"]["brand"],"high")
        self.assertEqual(out["confidence"]["os"],"medium")
        self.assertEqual(out["model"],"iPhone16,2")
        self.assertEqual(out["conflicts"],["os"])
        self.assertEqual(len(out["evidence"]["os"]),3)
        self.assertEqual(out["rules_version"],self.db.version)
        conflict = {"hostname":{"name":"iPhone-Lab"},"option60":{"vendor":"Android"}}
        out = classify(self.db, MAC, conflict, {"brand":"Lab"}, DEFAULTS)
        self.assertEqual(out["confidence"]["os"],"low")
        self.assertIsNone(out["os"])
        self.assertEqual(out["type"], "phone")
        self.assertEqual(out["brand"],"Lab")
        self.assertEqual(out["evidence"]["brand"][0]["source"],"manual")

    def test_brand_badges_and_confidence(self):
        for brand in ("Apple", "Huawei", "Xiaomi", "Samsung", "Lenovo", "TP-LINK",
                      "Synology", "QNAP", "Aqara", "Tuya"):
            result = classify(self.db, MAC, {}, {"brand": brand}, DEFAULTS)
            self.assertEqual(result["icon"], "brand-" + brand.lower())
            asset = ROOT / "tpac-device-identification/files/www/luci-static/resources/tpac-identification"
            self.assertTrue((asset / (result["icon"] + ".svg")).is_file())
        hints = {"hostname": {"name": "iPhone-Lab"}}
        self.assertEqual(classify(self.db, MAC, hints, {}, DEFAULTS)["icon"], "phone")
        hints["mdns"] = {"brand": "Apple"}
        self.assertEqual(classify(self.db, MAC, hints, {}, dict(DEFAULTS, mdns=True))["icon"], "brand-apple")
        hints["mdns"] = {"brand": "Samsung"}
        self.assertEqual(classify(self.db, MAC, hints, {}, dict(DEFAULTS, mdns=True))["icon"], "phone")

    def test_models_are_bounded_and_reported_values_take_priority(self):
        for token, data in self.db.meta["rules"]:
            if "model" not in data:
                continue
            result = classify(self.db, MAC, {"hostname": {"name": token}}, {}, DEFAULTS)
            self.assertEqual(result["model"], data["model"], token)
            self.assertEqual(result["brand"], data["brand"], token)
            self.assertEqual(result["type"], data["type"], token)
        for text in ("TS-2640", "iPhone-15-Pro", "iPhone-15plus", "mythinkpad-t14"):
            self.assertIsNone(classify(self.db, MAC, {"hostname": {"name": text}}, {}, DEFAULTS)["model"])
        hints = {"hostname": {"name": "iPhone-15"}, "mdns": {"model": "iPhone15,4"}}
        result = classify(self.db, MAC, hints, {}, dict(DEFAULTS, mdns=True))
        self.assertEqual(result["model"], "iPhone15,4")

    def test_package_catches_up_to_downloaded_slot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.db").write_bytes(BUNDLED.read_bytes())
            for active, previous in (("builtin", "a"), ("a", "builtin")):
                (root / "library.json").write_text(json.dumps(
                    dict(active=active, previous=previous, updated=1)))
                library = Library(root)
                self.assertEqual(library.current, active)
                self.assertIsNone(library.previous)
                library.db.close()

    def test_short_hostnames_require_exact_match(self):
        def by_name(name):
            return classify(self.db, MAC, {"hostname": {"name": name}}, {}, DEFAULTS)
        mac = by_name("Mac")
        self.assertEqual((mac["type"], mac["brand"], mac["os"]), ("computer", "Apple", "macOS"))
        self.assertEqual(mac["confidence"]["brand"], "medium")
        self.assertIsNone(mac["model"])
        self.assertEqual(mac["icon"], "computer")
        for other in ("machine", "MAC-address", "my-mac", "macaroni"):
            self.assertIsNone(by_name(other)["brand"])
        self.assertIsNone(by_name("PC")["os"])

    def test_fixed_download_endpoints(self):
        for channel, branch in (("stable", "main"), ("preview", "codex/0.3.0")):
            with patch("http.client.HTTPSConnection") as https:
                response = https.return_value.getresponse.return_value
                response.status = 200
                response.read.side_effect = [b"ok", b""]
                stream = io.BytesIO()
                download(stream, channel)
                self.assertEqual(stream.getvalue(), b"ok")
                https.assert_called_once_with("raw.githubusercontent.com", timeout=12)
                method, path = https.return_value.request.call_args.args
                self.assertEqual(method, "GET")
                self.assertEqual(path, f"/ChristianSwift/tpac-device-identification/refs/heads/{branch}/"
                                 "tpac-device-identification/files/usr/lib/tpac_identification/devices.db")
                https.return_value.close.assert_called_once()
        with patch("http.client.HTTPSConnection") as https:
            https.return_value.getresponse.return_value.status = 302
            with self.assertRaises(OSError):
                download(io.BytesIO())

    def test_invalid_inputs(self):
        for mac in ("01:00:00:00:00:00", "00:00:00:00:00:00", "mac", "../mac", None):
            self.assertFalse(valid_mac(mac))
        for values in ({}, {"name":"a\nb"}, {"brand":42}, {"type":"bad"}, {"os":"iOS"}, {"name":"x"*97},
                       {"model":"\u202e"}, {"brand":[]}, {"name":"\x00"}, {"name":"\ud800"}):
            with self.assertRaises(ValueError):
                validate_edit(values)
        for patch_data in ({"channel":"file:///tmp/file"},{"channel":False},{"interface":"any; reboot"},{"enabled":"0"},{"auto_update":1},
                           {"retention_days":False},{"retention_days":0},{"retention_days":366},{"url":"x"}):
            with self.assertRaises(ValueError):
                settings_for(DEFAULTS, patch_data)

    def test_ap_exact_match_and_conflicting_information(self):
        d = Inventory().devices()[0]
        original = copy.deepcopy(d)
        cap = capabilities(self.db,d)
        self.assertEqual(d,original)
        self.assertTrue(cap["matched"])
        self.assertFalse(cap["writable"])
        self.assertEqual(cap["features"]["wired_vlan"]["state"],"verified")
        self.assertEqual(cap["features"]["band_steering"]["state"],"unknown")
        self.assertEqual([r["id"] for r in cap["radios"]],[1,2])
        for clients in ([], [{"radio":1}], [{"radio":2}, {"radio":None}]):
            self.assertTrue(capabilities(self.db,dict(d,stations=clients,radios_in_use=1))["matched"])
        for info,reason in [({"firmware":"1.0.2 Build 20180831 Rel.16"},"firmware_changed"),
                            ({"hardware":"2.1"},"unknown_profile"),({"max_radios":1},"conflict"),
                            ({"radios_in_use":3},"conflict"),({"radios_in_use":"?"},"conflict"),
                            ({"stations":[{"radio":3}]},"conflict")]:
            cap = capabilities(self.db,dict(d,**info))
            self.assertEqual(cap["reason"],reason)
            self.assertFalse(cap["matched"])
            self.assertFalse(cap["radios"])
            self.assertNotIn("ports",cap["features"])


class Inputs(unittest.TestCase):
    def test_dhcp_hook_forwards_only_enabled_fields(self):
        # Exercise the shipped shell hook. Substitute only jshn and the RAM
        # directory on hosts without an OpenWrt root filesystem.
        hook = ROOT/"tpac-device-identification/files/etc/hotplug.d/dhcp/90-tpac-identification"
        script = hook.read_text().replace("dir=/var/run/tpac-identification", 'dir="$RUNTIME"')
        self.assertNotIn("/var/run/", script)
        script = script.replace(". /usr/share/libubox/jshn.sh", """
        json_init() { :; }
        json_add_string() { export "FIELD_$1=$2"; }
        json_dump() {
            "$PYTHON" -c 'import json,os;print(json.dumps({k:os.environ["FIELD_"+k] for k in ("ip","vendor","pattern")}))'
        }
        """)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = Sources(root/"run", root/"leases")
            self.addCleanup(source.close)
            settings = dict(DEFAULTS)
            pattern = "1,3,6,12,15,28,42,119,121"
            address = "192.0.2.52"
            path = source.runtime/MAC
            def hotplug(action, mac=MAC.upper()):
                env = dict(PATH=os.environ["PATH"], PYTHON=sys.executable, RUNTIME=str(source.runtime),
                           ACTION=action, MACADDR=mac, IPADDR=address, DNSMASQ_VENDOR_CLASS="android-dhcp-14",
                           DNSMASQ_REQUESTED_OPTIONS=pattern)
                subprocess.run(["sh", "-s"], input=script, text=True, check=True, env=env)
            hotplug("add")
            self.assertFalse(path.exists())
            source.configure(settings)
            hotplug("add")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            observed = source.gather({MAC:{"ip":address}}, settings, int(time.time()))[MAC]
            self.assertEqual(observed, {"option60":{"vendor":"android-dhcp-14"}, "option55":{"pattern":pattern}})
            hotplug("remove")
            self.assertFalse(path.exists())
            for field, suppressed in (("option60", "vendor"), ("option55", "pattern")):
                source.configure(dict(settings, **{field:False}))
                hotplug("update")
                self.assertEqual(json.loads(path.read_bytes())[suppressed], "")
            source.configure(dict(settings, enabled=False))
            hotplug("update")
            self.assertFalse(source.runtime.exists())

    def test_short_expired_and_ambiguous_leases(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"leases"
            path.write_text(f"bad\n1 {MAC} 192.0.2.1 stale *\n0 {MAC} 192.0.2.3 Desk *\n0 {MAC} 192.0.2.4 Lab *\n")
            self.assertEqual(len(dhcp_leases(path,NOW)[MAC]),2)
            s = Sources(Path(temp)/"ram",path)
            self.assertFalse(s.gather({MAC:{}},DEFAULTS,NOW)[MAC])
            self.assertEqual(s.gather({MAC:{"ip":"192.0.2.4"}},DEFAULTS,NOW)[MAC]["hostname"]["name"],"Lab")

    def test_passive_announcements_only(self):
        with self.assertRaises(ValueError):
            dns_name(b"\xc0\x00",0)
        target = "192.0.2.1"
        name = b"\x03Lab\x04_ipp\x04_tcp\x05local\x00"
        attrs = b"\x08ty=Laser\x06fn=Lab"
        frame = (struct.pack("!6H",0,0x8400,0,1,0,0)+name+struct.pack("!HHIH",16,1,120,len(attrs))+attrs)
        info = mdns(frame,target)
        self.assertEqual(info["model"],"Laser")
        self.assertIn("_ipp._tcp",info["service"])
        self.assertEqual(mdns(frame[:-1],target),{})
        self.assertFalse(ssdp(b"M-SEARCH * HTTP/1.1",target))
        notice = b"NOTIFY * HTTP/1.1\r\nNT: MediaRenderer:1\r\nSERVER: Example\r\nLOCATION: http://example.invalid\r\n"
        self.assertEqual(ssdp(notice,target),{"service":"MediaRenderer:1","vendor":"Example"})

    def test_each_source_stops_independently(self):
        with tempfile.TemporaryDirectory() as temp, patch("tpac_identification.sources.listen") as listen:
            s = Sources(Path(temp)/"ram")
            settings = dict(DEFAULTS,mdns=True,ssdp=True)
            s.configure(settings)
            self.assertEqual(set(s.sockets),{"mdns","ssdp"})
            s.configure(dict(settings,mdns=False))
            self.assertEqual(set(s.sockets),{"ssdp"})
            s.configure(DEFAULTS)
            self.assertFalse(s.sockets)
            self.assertEqual(listen.return_value.close.call_count,2)
            s.close()


if __name__ == "__main__":
    unittest.main()
