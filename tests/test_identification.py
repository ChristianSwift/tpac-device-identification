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
sys.path[:0] = [str(ROOT / "tpac/files/usr/lib"), str(ROOT / "tpac-device-identification/files/usr/lib")]
from fixture_controller import Inventory
from tpac.isapi import IsapiApp, ApiError, PREFIX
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
        self.assertEqual(self.db.meta, dict(source, oui_sha256=self.db.meta["oui_sha256"]))
        self.assertGreater(self.db.count, 30000)
        self.assertLess(self.db.path.stat().st_size, 2_000_000)
        self.assertIn("Intel", self.db.vendor(ADAPTER))
        self.assertIsNone(self.db.vendor("02:1b:21:aa:00:01"))
        self.assertEqual(BUNDLED.read_bytes()[:8], MAGIC)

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

    def test_fixed_download_endpoints(self):
        for channel, branch in (("stable", "main"), ("preview", "codex/0.2.0")):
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
                self.assertEqual(path, f"/ChristianSwift/luci-app-tpac/refs/heads/{branch}/"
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


class Service(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inv = Inventory(8)
        self.inv.leases(self.root/"leases")
        self.app = IsapiApp(self.inv,state_dir=self.root,token="test")
        self.bridge = self.app.identification
        self.worker = None
        self.addCleanup(self.close)

    def close(self):
        if self.worker:
            self.worker.close()
            self.worker = None

    def start(self, bundled=BUNDLED):
        self.close()
        self.sources = Sources(self.root/"ram",self.root/"leases")
        self.worker = Worker(self.bridge,self.sources,bundled)
        self.worker.refresh()
        self.bridge.request = self.worker.command

    def api(self,path,method="GET",data=None,headers=None):
        return self.app.handle(method,PREFIX+path,json.dumps(data).encode() if data is not None else b"",
                               {"X-TPAC-Token":"test"} if headers is None else headers)[1]

    def test_absent_and_failed_module_still_serve_v1(self):
        legacy = self.api("/clients")
        self.assertEqual(len(legacy["clients"]),8)
        self.assertNotIn("identification",legacy["clients"][0])
        self.assertFalse(self.api("/identification/status")["installed"])
        with self.assertRaises(ApiError) as ctx:
            self.api(PATH+"/identity","PUT",{"name":"x"})
        self.assertEqual(ctx.exception.status,503)
        self.start()
        self.bridge.thread = threading.current_thread()
        self.bridge.published = (time.monotonic()-61,self.bridge.published[1])
        self.assertEqual(self.api("/clients"),legacy)
        self.assertNotIn("capabilities",self.api("/aps")["devices"][0])
        self.assertEqual(self.api("/identification/status")["error"],"timeout")
        self.assertEqual(self.api("/status")["connected"],2)
        self.bridge.thread = None

    def test_auth_invalid_mac_and_legacy_names(self):
        for method,path in (("GET",PATH),("GET","/identification/status"),("POST","/identification/refresh"),
                            ("PUT",PATH+"/identity"),("DELETE",PATH+"/identity")):
            with self.assertRaises(ApiError) as ctx:
                self.api(path,method,{},headers={})
            self.assertEqual(ctx.exception.status,401)
        self.start()
        for path in ("/clients/nope","/clients/ff:ff:ff:ff:ff:ff","/clients?scope=invalid"):
            with self.assertRaises(ApiError) as ctx:
                self.api(path)
            self.assertEqual(ctx.exception.status,400)
        self.api("/clients/names","PUT",{"mac":MAC,"name":"Desk"})
        self.assertEqual(self.api("/clients/names")["names"],{MAC:"Desk"})
        self.assertEqual(self.api(PATH)["client"]["name"],"Desk")
        self.assertEqual(self.api("/events?history=8")["events"][0]["client_name"],"Desk")
        self.assertEqual(len(self.api("/clients",headers={"Authorization":"Bearer test"})["clients"]),8)

    def test_snapshot_read_only_aggregate_isolation_and_firmware_invalidation(self):
        self.inv.devices_data[1]["stations"].append(self.inv.devices_data[0]["stations"][0])
        self.start()
        with patch.object(self.sources,"gather",side_effect=AssertionError), \
                patch.object(self.worker.library.db,"vendor",side_effect=AssertionError), \
                patch.object(self.worker.history,"flush",side_effect=AssertionError):
            for _ in range(5):
                summary = self.api("/clients")["clients"][0]["identification"]
                self.assertNotIn("evidence",summary)
                self.assertIn("evidence",self.api(PATH)["client"]["identification"])
            result = self.api("/aps")
            for key in ("type","brand"):
                self.assertEqual(sum(g["count"] for g in result["distribution"][key]),8)
                self.assertTrue(any(not g["label"] for g in result["distribution"][key]))
            self.assertNotIn("Apple",json.dumps(self.api("/dashboard")))
            self.assertNotIn(MAC,json.dumps(self.api("/dashboard")))
            ap = self.inv.devices_data[0]
            self.assertTrue(self.api("/aps/"+ap["identity"])["device"]["capabilities"]["matched"])
            ap["firmware"] = "other"
            self.assertNotIn("capabilities",self.api("/aps/"+ap["identity"])["device"])

    def test_manual_per_field_refresh_restart_clear_reset(self):
        self.start()
        def detail():
            return self.api(PATH)["client"]["identification"]
        self.api(PATH+"/identity","PUT",{"brand":"TP-LINK","name":"Lab"})
        self.api(PATH+"/identity","PUT",{"fields":{"type":"network","model":"TL-AP1308GI-PoE"}})
        self.assertEqual(detail()["os"],"iOS")
        self.assertEqual(detail()["brand"],"TP-LINK")
        self.assertEqual(self.api("/events")["events"][0]["client_name"],"Lab")
        self.assertFalse(self.api("/aps")["devices"][1]["capabilities"]["matched"])
        self.api("/identification/clear","POST")
        self.start()
        self.assertEqual(detail()["name"],"Lab")
        self.assertEqual(detail()["type"],"network")
        self.api(PATH+"/identity","PUT",{"brand":""})
        self.assertEqual(detail()["brand"],"Apple")
        self.assertTrue(detail()["manual"])
        self.api("/identification/refresh","POST")
        self.assertFalse(self.api("/identification/refresh","POST")["queued"])
        for _ in range(2):
            self.api(PATH+"/identity","DELETE")
        self.assertFalse(detail()["manual"])
        self.assertEqual(detail()["name"],"iPhone-Lab")
        self.assertEqual(detail()["type"],"phone")
        self.assertEqual((self.worker.manual_path.stat().st_mode & 0o777),0o600)

    def test_disable_and_restore(self):
        self.start()
        self.api("/identification/settings","PUT",{"settings":{"enabled":False}})
        self.assertFalse(self.api("/identification/status")["active"])
        self.assertFalse(self.sources.runtime.exists())
        self.assertNotIn("identification",self.api(PATH)["client"])
        self.assertNotIn("distribution",self.api("/aps"))
        self.start()
        self.assertFalse(self.api("/identification/status")["active"])
        self.api("/identification/settings","PUT",{"enabled":True})
        self.assertIn("identification",self.api(PATH)["client"])

    def test_roaming_offline_expiry_and_alias_retention(self):
        self.start()
        self.api(PATH+"/identity","PUT",{"name":"Keepsake"})
        a,b = self.inv.devices_data
        sta = a["stations"].pop(0)
        now = int(time.time())
        self.inv.record(MAC,"client_roam",now,ap=b["identity"],previous_ap=a["identity"],radio=2,ssid=sta["ssid"])
        self.inv.record(MAC,"sta_disassoc",now,ap=b["identity"])
        self.worker.refresh(now)
        self.assertEqual(len(self.api("/clients")["clients"]),7)
        offline, = self.api("/clients?scope=offline")["clients"]
        self.assertEqual(offline["mac"],MAC)
        self.assertEqual(offline["identification"]["name"],"Keepsake")
        events = self.api(PATH)["history"]
        self.assertEqual(events[0]["data"]["ssid"],sta["ssid"])
        self.assertEqual(events[1]["data"]["previous_ap"],a["identity"])
        self.assertEqual(events[1]["data"]["radio"],2)
        self.inv.rows.clear()
        self.start()
        self.assertEqual(self.api(PATH)["history"],events)
        self.worker.refresh(now+30*86400+1)
        self.assertEqual(self.api("/clients?scope=offline")["clients"],[])
        self.assertIn(MAC,self.worker.manual)
        self.assertNotIn(MAC,self.bridge.read()["history"])

    def test_hotplug_dhcp_source_and_mismatched_ip(self):
        self.start()
        path = self.sources.runtime/MAC
        row = dict(ip="192.0.2.10",vendor="Android",pattern="1,3,6,15,26,28,51,58,59,43")
        path.write_text(json.dumps(row))
        self.worker.refresh()
        status = self.api("/identification/status")
        self.assertTrue(status["sources"]["option55"])
        self.assertTrue(status["sources"]["option60"])
        self.assertIn("os",self.api(PATH)["client"]["identification"]["conflicts"])
        path.write_text(json.dumps(dict(row,ip="192.0.2.22")))
        self.worker.refresh()
        self.assertNotIn("option55",self.api(PATH)["client"]["identification"]["sources"])
        self.api("/identification/settings","PUT",{"option55":False,"option60":False})
        self.assertFalse(self.sources.runtime.exists())

    def test_corrupt_database_recovery_update_and_rollback(self):
        bad = self.root/"broken"
        bad.write_bytes(BUNDLED.read_bytes()[:-32])
        self.start(bad)
        self.assertFalse(self.api("/identification/status")["active"])
        self.assertNotIn("identification",self.api(PATH)["client"])
        bad.write_bytes(BUNDLED.read_bytes())
        self.worker.refresh()
        self.assertTrue(self.api("/identification/status")["active"])
        library = self.worker.library
        old = library.db.version
        self.assertTrue(library.install(newer(self.root/"next")))
        self.assertNotEqual(library.db.version,old)
        self.assertEqual(library_version(library.root),library.db.version)
        f = self.root/"candidate"
        f.write_bytes(b"invalid")
        with self.assertRaises(ValueError):
            library.install(f)
        self.assertEqual(library.db.version,"2026.12.22.2")
        library.rollback()
        self.assertEqual(library.db.version,old)

    def test_automatic_update_off_and_manual_local_import(self):
        self.start()
        self.worker.next_update = 0
        with patch("tpac_identification.database.download",side_effect=AssertionError):
            self.worker.refresh()
            self.assertFalse(self.worker.updating)
            newer(self.worker.root/"incoming.db")
            self.assertTrue(self.api("/identification/update","POST",{"source":"local"})["queued"])
            self.assertFalse(self.api("/identification/update","POST",{})["queued"])
            for _ in range(150):
                if self.worker.finish_update():
                    break
                time.sleep(.01)
            self.assertEqual(self.worker.update_status,"updated")
            self.worker.refresh()
            self.assertEqual(self.api(PATH)["client"]["identification"]["rules_version"],"2026.12.22.2")
            self.api("/identification/rollback","POST")
            self.assertEqual(self.worker.update_status,"rolled_back")

    def test_helper_lifecycle_remove_and_reinstall_without_controller_restart(self):
        # Exercise the real import boundary. Use a private source directory to
        # avoid touching a real hotplug directory when running with privileges.
        from tpac import identification
        import tpac_identification
        marker = self.root / "entry"
        marker.touch()
        factory = lambda: Sources(self.root/"ram",self.root/"leases")
        modules = {k: v for k, v in sys.modules.items() if k.startswith("tpac_identification")}
        self.addCleanup(sys.modules.update, modules)
        with patch.object(identification,"ENTRY",marker), patch.object(tpac_identification,"Sources",factory), \
                patch("importlib.import_module",return_value=tpac_identification):
            self.addCleanup(self.bridge.close)
            self.bridge.check()
            self.assertTrue(self.api("/identification/refresh","POST")["ok"])
            active = self.api("/clients")
            self.assertIn("identification",active["clients"][0])
            marker.unlink()
            self.bridge.check()
            self.assertNotIn("identification",self.api("/clients")["clients"][0])
            self.bridge.thread.join(2)
            self.bridge.check()
            self.assertFalse(self.api("/identification/status")["installed"])
            self.assertFalse((self.root/"ram").exists())
            marker.touch()
            self.bridge.check()
            self.assertTrue(self.api("/identification/refresh","POST")["ok"])
            self.assertEqual(self.api("/clients"),active)
            self.assertEqual(len(self.api(PATH)["history"]),1)
            self.bridge.close()

    def test_full_cache_keeps_basic_rows_and_history_bounded(self):
        # Simulate a deployment larger than the offline cache. No connected
        # station may disappear from either the list or distribution totals.
        self.inv = self.app.controller = self.bridge.controller = Inventory(513)
        self.inv.leases(self.root/"leases")
        self.start()
        self.assertEqual(len(self.api("/clients?scope=online")["clients"]), 513)
        counts = self.api("/aps")["distribution"]["brand"]
        self.assertEqual(sum(group["count"] for group in counts), 513)
        self.assertEqual(len(self.worker.history.records), 512)
        now = int(time.time())
        for offset in range(1100):
            self.inv.record(MAC, "client_roam", now+offset, ap="test-b", previous_ap="test-a", radio=2)
        self.worker.refresh(now+1100)
        self.assertLessEqual(len(self.worker.history.events), 1024)
        self.assertEqual(len(self.api(PATH)["history"]), 64)

    def test_no_extra_history_writes_during_steady_polling(self):
        self.start()
        baseline = self.worker.history.path.stat().st_mtime_ns
        now = int(time.time())
        for offset in (10,20,30,1200,1800):
            self.worker.refresh(now+offset)
            self.api("/clients?scope=all")
        self.assertEqual(self.worker.history.path.stat().st_mtime_ns,baseline)
        self.inv.devices_data[0]["connected"] = False
        self.worker.refresh(now+1850)
        self.assertEqual(len(self.api("/clients?scope=offline")["clients"]),4)
        self.assertEqual(len(self.api("/clients?scope=online")["clients"]),4)

    def test_overflow_order_changes_and_shutdown_preserve_history(self):
        self.inv = self.app.controller = self.bridge.controller = Inventory(513)
        self.inv.leases(self.root/"leases")
        self.start()
        history = self.worker.history
        tracked = set(history.records)
        now = int(time.time())
        from tpac_identification import history as storage
        with patch.object(storage, "atomic_write_json", wraps=storage.atomic_write_json) as write:
            for elapsed in (15, 900, 1801):
                self.inv.devices_data.reverse()
                self.worker.refresh(now + elapsed)
                self.assertEqual(set(history.records), tracked)
                self.assertEqual(len(self.api("/clients?scope=all")["clients"]), 513)
            write.assert_not_called()
            self.close()
            write.assert_called_once()
        restored = storage.History(history.path.parent)
        self.assertEqual(set(restored.records), tracked)
        self.assertEqual({r["last_seen"] for r in restored.records.values()}, {now + 1801})

    def test_bad_update_keeps_active_index_and_permission_denied_is_atomic(self):
        self.start()
        original = self.worker.library.db.digest
        (self.worker.root/"incoming.db").write_bytes(b"bad")
        self.api("/identification/update","POST",{"source":"local"})
        for _ in range(100):
            if self.worker.finish_update():
                break
            time.sleep(.01)
        self.assertEqual(self.worker.library.db.digest,original)
        self.assertEqual(self.worker.update_status,"failed")
        with patch("tpac_identification.atomic_write_json",side_effect=OSError("full")):
            with self.assertRaises(OSError):
                self.worker.command("edit",{"mac":MAC,"fields":{"name":"No"}})
        self.assertNotIn(MAC,self.worker.manual)
        self.assertFalse(self.api(PATH)["client"]["identification"]["manual"])

    def test_corrupt_active_slot_reverts_to_last_valid_slot(self):
        self.start()
        lib = self.worker.library
        lib.install(newer(self.root/"v2"))
        lib.install(newer(self.root/"v3","2026.12.22.3"))
        lib.db.path.write_bytes(b"damaged")
        self.worker.refresh()
        self.assertEqual(self.worker.library.db.version,"2026.12.22.2")
        self.assertTrue(self.api("/identification/status")["active"])
        self.assertEqual(self.api("/identification/status")["error"],"invalid_database")

    def test_interrupted_pointer_commit_preserves_both_versions(self):
        self.start()
        lib = self.worker.library
        lib.install(newer(self.root/"v2"))
        lib.install(newer(self.root/"v3", "2026.12.22.3"))
        with patch("tpac_identification.database.atomic_write_json", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                lib.install(newer(self.root/"v4", "2026.12.22.4"))
        self.start()
        lib = self.worker.library
        self.assertEqual(lib.db.version, "2026.12.22.3")
        lib.rollback()
        self.assertEqual(lib.db.version, "2026.12.22.2")
        lib.pointer.write_bytes(b"{")
        self.start()
        self.assertEqual(self.worker.library.current, "builtin")
        self.assertTrue(self.api("/identification/status")["active"])
        self.assertEqual(self.api("/identification/status")["error"], "invalid_database")

    def test_malformed_vendor_is_rejected_even_with_matching_checksum(self):
        path = newer(self.root/"v2")
        data = path.read_bytes()
        magic, _, size, count = HEADER.unpack_from(data)
        payload = data[HEADER.size:-1] + b"\xff"
        digest = hashlib.sha256(struct.pack(">II", size, count) + payload).digest()
        path.write_bytes(HEADER.pack(magic, digest, size, count) + payload)
        with self.assertRaises(ValueError):
            Database(path)

    def test_disabled_restart_removes_abandoned_collector_switch(self):
        self.start()
        self.worker.command("settings", {"enabled":False})
        self.close()
        runtime = self.root/"ram"
        runtime.mkdir()
        (runtime/"enabled").write_text("1 1\n")
        self.start()
        self.assertFalse(runtime.exists())
        self.assertFalse(self.api("/identification/status")["sources"])

    def test_weekly_update_opt_in_and_preview_channel(self):
        self.start()
        self.worker.next_update = 0
        with patch("tpac_identification.database.download") as fetch:
            fetch.side_effect = lambda out, channel: out.write(BUNDLED.read_bytes())
            self.api("/identification/settings", "PUT", {"auto_update":True, "channel":"preview"})
            self.assertTrue(self.worker.updating)
            with self.assertRaises(ValueError):
                self.worker.command("settings", {"channel":"stable"})
            for _ in range(150):
                if self.worker.finish_update():
                    break
                time.sleep(.01)
            self.assertEqual(self.worker.update_status, "current")
            self.assertEqual(fetch.call_args.args[1], "preview")
            self.start()
            self.assertGreater(self.worker.next_update, time.monotonic()+6*86400)
            fetch.assert_called_once()

    def test_hotplug_disappears_and_settings_reject_unknown_source(self):
        self.start()
        self.assertTrue((self.root/"ram/enabled").exists())
        self.worker.command("settings",{"option60":False,"option55":False})
        self.assertFalse((self.root/"ram/enabled").exists())
        with self.assertRaises(ValueError):
            self.worker.command("update",{"source":"https://example.invalid"})


def library_version(root):
    lib = Library(root)
    try:
        return lib.db.version
    finally:
        lib.db.close()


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
