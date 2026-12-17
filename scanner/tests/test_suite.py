"""
Comprehensive test suite for AegisUSB.
Covers: RiskEngine, Pipeline, CaseManager, BaselineEngine, PayloadDetector, RuleEngine.
Run with: python -m scanner.tests.test_suite
"""
import asyncio
from contextlib import closing
import os
import sys
import sqlite3
import tempfile
import unittest
from datetime import datetime
from unittest.mock import MagicMock, patch, AsyncMock

# Ensure the package root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from scanner.core.device import USBDevice
from scanner.core.custody import (
    ChainOfCustodyManifest,
    check_read_only_volumes,
    generate_case_id,
    sha256_file,
)
from scanner.core.fingerprint import FingerprintService
from scanner.core.risk import RiskEngine
from scanner.core.pipeline import ScanPipeline
from scanner.core.case_manager import CaseManager
from scanner.engines.baseline import BehavioralBaseline, WindowsDiscovery, LinuxDiscovery
from scanner.engines.deep_inspect import analyze_pe_file, inspect_iso_container, inspect_office_macros
from scanner.engines.forensics import FileForensics
from scanner.engines.hid_monitor import KeystrokeBurstDetector
from scanner.engines.id_lookup import USBIDLookup
from scanner.engines.network import NetworkIntelEngine
from scanner.engines.offline import OfflineEvidenceDiscovery
from scanner.engines.payload import PayloadDetector
from scanner.engines.win_artifacts import WindowsArtifactParser, parse_filetime_bytes
from scanner.engines.win_user_artifacts import WindowsUserArtifactAnalyzer, parse_lnk_binary
from scanner.rules.engine import ThreatRuleEngine
from scanner.ui.renderer import Renderer


def _make_device(**kwargs) -> USBDevice:
    """Factory for test devices with sensible defaults."""
    defaults = dict(
        vendor_id="1234", product_id="5678",
        serial_number="TEST-SERIAL-001",
        friendly_name="Test USB Device",
        vendor_name="TestCorp", device_class="Mass Storage",
    )
    defaults.update(kwargs)
    return USBDevice(**defaults)

# 1. RISK ENGINE TESTS

class TestRiskEngine(unittest.TestCase):

    def test_clean_device_is_low_risk(self):
        d = _make_device()
        self.assertEqual(RiskEngine.assess_risk(d), "Low")

    def test_critical_rule_match_raises_risk(self):
        d = _make_device()
        match = MagicMock()
        match.severity = "Critical"
        d.rule_matches = [match]
        self.assertEqual(RiskEngine.assess_risk(d), "Critical")

    def test_high_rule_match(self):
        d = _make_device()
        match = MagicMock()
        match.severity = "High"
        d.rule_matches = [match]
        self.assertIn(RiskEngine.assess_risk(d), ["High", "Critical"])

    def test_anomaly_alerts_raise_risk(self):
        d = _make_device()
        d.anomaly_alerts = ["NEW_HARDWARE: device X is new"]
        risk = RiskEngine.assess_risk(d)
        self.assertNotEqual(risk, "Critical")  # anomaly alone ≠ critical

    def test_payload_alerts_raise_risk(self):
        d = _make_device()
        d.payload_alerts = [{"name": "evil.exe", "reason": ["PE executable"]}]
        risk = RiskEngine.assess_risk(d)
        self.assertIn(risk, ["Medium", "High", "Critical"])

    def test_multiple_signals_stack(self):
        d = _make_device()
        match = MagicMock()
        match.severity = "High"
        d.rule_matches = [match]
        d.anomaly_alerts = ["UNAUTHORIZED_TIME: connected at 02:00"]
        d.payload_alerts = [{"name": "nc.exe", "reason": ["suspicious string: netcat"]}]
        risk = RiskEngine.assess_risk(d)
        self.assertIn(risk, ["High", "Critical"])

# 2. ASYNC PIPELINE TESTS

class TestScanPipeline(unittest.IsolatedAsyncioTestCase):

    async def test_pipeline_calls_process_on_each_engine(self):
        """Each engine's process() must be called for every device."""
        engine_a = MagicMock()
        engine_a.process = MagicMock()
        engine_b = MagicMock()
        engine_b.process = MagicMock()

        pipeline = ScanPipeline([engine_a, engine_b])
        devices = [_make_device(serial_number="A"), _make_device(serial_number="B")]

        await pipeline.execute(devices)

        self.assertEqual(engine_a.process.call_count, 2)
        self.assertEqual(engine_b.process.call_count, 2)

    async def test_pipeline_handles_engine_crash_gracefully(self):
        """A crashing engine must NOT abort the remaining engines."""
        bad_engine = MagicMock()
        bad_engine.process = MagicMock(side_effect=RuntimeError("Engine exploded"))

        good_engine = MagicMock()
        good_engine.process = MagicMock()

        pipeline = ScanPipeline([bad_engine, good_engine])
        devices = [_make_device()]

        # Must not raise
        await pipeline.execute(devices)
        good_engine.process.assert_called_once()

    async def test_pipeline_returns_devices(self):
        pipeline = ScanPipeline([])
        devices = [_make_device()]
        result = await pipeline.execute(devices)
        self.assertEqual(result, devices)

    async def test_empty_device_list(self):
        pipeline = ScanPipeline([MagicMock()])
        result = await pipeline.execute([])
        self.assertEqual(result, [])

# 3. CASE MANAGER (SQLite) TESTS

class TestCaseManager(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        # Patch the DB_FILE path to use a temp file
        CaseManager.DB_FILE = self.tmp.name
        self.cm = CaseManager()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_tables_created_on_init(self):
        with closing(sqlite3.connect(self.tmp.name)) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("devices", tables)
        self.assertIn("forensic_artifacts", tables)

    def test_record_scan_inserts_device(self):
        d = _make_device(serial_number="DB-TEST-001")
        self.cm.record_scan([d])
        with closing(sqlite3.connect(self.tmp.name)) as conn:
            row = conn.execute("SELECT serial FROM devices WHERE serial=?", ("DB-TEST-001",)).fetchone()
        self.assertIsNotNone(row)

    def test_record_scan_upserts_on_conflict(self):
        """Scanning same device twice should update last_seen, not duplicate."""
        d = _make_device(serial_number="DB-UPSERT-001")
        self.cm.record_scan([d])
        self.cm.record_scan([d])
        with closing(sqlite3.connect(self.tmp.name)) as conn:
            count = conn.execute("SELECT COUNT(*) FROM devices WHERE serial=?", ("DB-UPSERT-001",)).fetchone()[0]
        self.assertEqual(count, 1)

    def test_record_suspicious_artifact(self):
        d = _make_device(serial_number="ARTIFACT-TEST")
        d.file_forensics = [{"filename": "evil.exe", "path": "/usb/evil.exe",
                             "sha256": "abc123", "suspicious": True}]
        self.cm.record_scan([d])
        with closing(sqlite3.connect(self.tmp.name)) as conn:
            row = conn.execute("SELECT filename FROM forensic_artifacts WHERE device_serial=?",
                               ("ARTIFACT-TEST",)).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "evil.exe")

    def test_non_suspicious_artifacts_not_stored(self):
        d = _make_device(serial_number="CLEAN-DEVICE")
        d.file_forensics = [{"filename": "readme.txt", "path": "/usb/readme.txt",
                             "sha256": "def456", "suspicious": False}]
        self.cm.record_scan([d])
        with closing(sqlite3.connect(self.tmp.name)) as conn:
            count = conn.execute("SELECT COUNT(*) FROM forensic_artifacts WHERE device_serial=?",
                                 ("CLEAN-DEVICE",)).fetchone()[0]
        self.assertEqual(count, 0)

# 4. BASELINE ENGINE TESTS

class TestBehavioralBaseline(unittest.TestCase):

    def setUp(self):
        # Use a temp file so we don't pollute the real baseline
        self.tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        self.tmp.close()
        BehavioralBaseline._JSON_FILE = self.tmp.name
        self.bl = BehavioralBaseline()
        # Seed with known data
        self.bl._known_serials = {"KNOWN-SERIAL"}
        self.bl._known_vendors = {"trustedcorp"}

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_known_device_no_alert(self):
        d = _make_device(serial_number="KNOWN-SERIAL", vendor_name="TrustedCorp",
                         last_connect=datetime(2024, 6, 15, 10, 0))  # working hours
        d.anomaly_alerts = []
        self.bl.process(d)
        # No NEW_HARDWARE alert expected
        new_hw = [a for a in d.anomaly_alerts if "NEW_HARDWARE" in a]
        self.assertEqual(new_hw, [])

    def test_new_device_triggers_alert(self):
        d = _make_device(serial_number="BRAND-NEW-SERIAL", vendor_name="UnknownCorp",
                         vendor_id="abcd", product_id="1234",
                         last_connect=datetime(2024, 6, 15, 10, 0))
        d.anomaly_alerts = []
        self.bl._known_serials = {"OTHER"}  # non-empty so new detection works
        self.bl.process(d)
        new_hw = [a for a in d.anomaly_alerts if "NEW_HARDWARE" in a]
        self.assertTrue(len(new_hw) > 0)

    def test_off_hours_triggers_alert(self):
        d = _make_device(serial_number="KNOWN-SERIAL", vendor_name="TrustedCorp",
                         last_connect=datetime(2024, 6, 15, 3, 0))  # 3 AM
        d.anomaly_alerts = []
        self.bl.process(d)
        time_alerts = [a for a in d.anomaly_alerts if "UNAUTHORIZED_TIME" in a]
        self.assertTrue(len(time_alerts) > 0)

    def test_system_whitelist_skipped(self):
        d = _make_device(serial_number="SYS-001", vendor_name="Microsoft",
                         last_connect=datetime(2024, 6, 15, 3, 0))
        d.anomaly_alerts = []
        self.bl.process(d)
        # Microsoft is whitelisted — zero alerts even at 3 AM
        self.assertEqual(d.anomaly_alerts, [])

    def test_update_persists_serial(self):
        d = _make_device(serial_number="PERSIST-001", vendor_name="NewCorp")
        self.bl.update(d)
        self.assertIn("PERSIST-001", self.bl._known_serials)

    def test_update_persists_vendor(self):
        d = _make_device(serial_number="PERSIST-002", vendor_name="PersistCorp")
        self.bl.update(d)
        self.assertIn("persistcorp", self.bl._known_vendors)

# 5. PAYLOAD DETECTOR TESTS

class TestPayloadDetector(unittest.TestCase):

    def setUp(self):
        self.pd = PayloadDetector()

    def test_non_storage_device_skipped(self):
        d = _make_device(device_class="HID Device", drive_letter=None)
        d.payload_alerts = []
        self.pd.process(d)
        self.assertEqual(d.payload_alerts, [])

    def test_storage_device_with_no_drive_skipped(self):
        d = _make_device(device_class="Mass Storage", drive_letter=None, device_path=None)
        d.payload_alerts = []
        self.pd.process(d)
        self.assertEqual(d.payload_alerts, [])

    def test_autorun_detected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a fake autorun.inf
            open(os.path.join(tmpdir, "autorun.inf"), "w").close()
            d = _make_device(device_class="Mass Storage", drive_letter=tmpdir)
            d.payload_alerts = []
            self.pd.process(d)
            hits = [a for a in d.payload_alerts if "autorun" in str(a).lower()]
            self.assertTrue(len(hits) > 0)

    def test_suspicious_extension_detected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            open(os.path.join(tmpdir, "payload.exe"), "wb").close()
            d = _make_device(device_class="Mass Storage", drive_letter=tmpdir)
            d.payload_alerts = []
            self.pd.process(d)
            hits = [a for a in d.payload_alerts if ".exe" in str(a).lower()]
            self.assertTrue(len(hits) > 0)

    def test_mz_magic_bytes_detected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            p = os.path.join(tmpdir, "disguised.txt")
            with open(p, "wb") as f:
                f.write(b"MZ" + b"\x00" * 100)  # PE header in disguise
            d = _make_device(device_class="Mass Storage", drive_letter=tmpdir)
            d.payload_alerts = []
            self.pd.process(d)
            hits = [a for a in d.payload_alerts if "PE executable" in str(a)]
            self.assertTrue(len(hits) > 0)


# 6. FILE FORENSICS TESTS

class TestFileForensics(unittest.TestCase):

    def test_file_forensics_populates_device_and_calculates_metrics(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = os.path.join(tmpdir, "invoice.exe.pdf")
            with open(sample, "wb") as f:
                f.write(b"MZ" + os.urandom(2048))

            d = _make_device(device_class="Mass Storage", drive_letter=tmpdir)
            ff = FileForensics()
            # Run without polluting repo cwd with quarantine folder
            with patch.object(ff, "_quarantine_artifact") as mock_q:
                ff.process(d)
                self.assertEqual(len(d.file_forensics), 1)
                rec = d.file_forensics[0]
                self.assertTrue(rec["suspicious"])
                self.assertTrue(rec["double_extension"])
                self.assertGreater(rec["entropy"], 0.0)
                self.assertIn("PE executable", rec["magic_hits"])
                mock_q.assert_called_once()


# 7. THREAT RULE ENGINE & DISCOVERY & RENDERER TESTS

class TestThreatRulesAndHelpers(unittest.TestCase):

    def test_rule_engine_fires_badusb_and_high_risk(self):
        engine = ThreatRuleEngine()
        d = _make_device(vendor_id="239a", device_type="Microcontroller")
        d.payload_alerts = [{"name": "payload.exe", "reason": ["PE executable"]}]
        engine.process(d)
        names = {m.rule_name for m in d.rule_matches}
        self.assertIn("High-Confidence BadUSB / Rubber Ducky", names)
        self.assertIn("Microcontroller / Attack Platform", names)
        self.assertIn("High Risk Device", names)

    def test_clean_serial_preserves_windows_instance_ids(self):
        self.assertEqual(WindowsDiscovery._clean_serial("4C5300012345&0"), "4C5300012345")
        self.assertEqual(WindowsDiscovery._clean_serial("7&1a2b3c4d&0&0000"), "7&1a2b3c4d&0")

    def test_baseline_serial_case_insensitive_and_multi_host(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write('{"OTHER-HOST": {"vendors": ["acme"], "serials": ["XYZ"], "users": []}}')
            old = BehavioralBaseline._JSON_FILE
            BehavioralBaseline._JSON_FILE = tmp_path
            try:
                bl = BehavioralBaseline()
                d = _make_device(serial_number="abc-123", vendor_name="TestCorp",
                                 last_connect=datetime(2024, 6, 15, 10, 0))
                bl.update(d)
                d.anomaly_alerts = []
                bl.process(d)
                self.assertEqual([a for a in d.anomaly_alerts if "NEW_HARDWARE" in a], [])
                with open(tmp_path, encoding="utf-8") as f:
                    import json
                    saved = json.load(f)
                self.assertIn("OTHER-HOST", saved)
            finally:
                BehavioralBaseline._JSON_FILE = old
        finally:
            os.unlink(tmp_path)

    def test_renderer_html_escapes_untrusted_input(self):
        d = _make_device(friendly_name="<script>alert(1)</script>")
        d.anomaly_alerts = ["<img src=x onerror=alert(1)>"]
        out = Renderer.render_html([d], case_id="<bad>")
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", out)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", out)

    def test_id_lookup_preserves_vendor_names_with_commas(self):
        lookup = USBIDLookup.__new__(USBIDLookup)
        self.assertEqual(
            lookup._normalize("Western Digital Technologies, Inc."),
            "Western Digital Technologies, Inc.",
        )
        self.assertEqual(
            lookup._normalize("@oem12.inf,%mfg%;SanDisk Corp."),
            "SanDisk Corp.",
        )

    def test_renderer_card_lines_have_uniform_width(self):
        import re
        d = _make_device(
            friendly_name="WD Elements 2621",
            vendor_name="Western Digital Technologies, Inc.",
            first_connect=datetime(2026, 12, 10, 8, 55, 35),
            last_connect=datetime(2026, 12, 10, 8, 55, 35),
        )
        d.anomaly_alerts = ["NEW_HARDWARE: test alert"]
        card = Renderer.render_device(d, display_number=1)
        widths = {len(re.sub(r"\033\[[^m]*m", "", line)) for line in card.splitlines()}
        self.assertEqual(widths, {74})


# 8. UPGRADED PENDRIVE & BADUSB DETECTION TESTS

class TestUpgradedDetectors(unittest.TestCase):

    def test_payload_detects_utf16_lnk_and_zip_entries(self):
        import zipfile
        pd = PayloadDetector()
        with tempfile.TemporaryDirectory() as tmpdir:
            # Weaponized .lnk with LNK magic header + UTF-16LE powershell payload
            lnk_path = os.path.join(tmpdir, "Documents.lnk")
            with open(lnk_path, "wb") as f:
                f.write(b"\x4c\x00\x00\x00" + b"\x00" * 16 + "powershell.exe -EncodedCommand AAAA".encode("utf-16le"))

            # Malicious .zip containing .ps1
            zip_path = os.path.join(tmpdir, "backup.zip")
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("run.ps1", "IEX (New-Object Net.WebClient)")

            d = _make_device(device_class="Mass Storage", drive_letter=tmpdir)
            pd.process(d)
            joined = str(d.payload_alerts).lower()
            self.assertIn("lnk target indicator: powershell", joined)
            self.assertIn("archive contains .ps1", joined)

    def test_wmi_disk_record_parsing_sets_drive_and_bootable(self):
        wd = WindowsDiscovery()
        devs = wd._parse_wmi_disk_records([{
            "Model": "SanDisk Extreme",
            "SerialNumber": "4C5300012345",
            "Size": 64000000000,
            "PNPDeviceID": "USBSTOR\\DISK&VEN_SANDISK&PROD_EXTREME\\4C5300012345&0",
            "Bootable": True,
            "DriveLetters": ["E:", "F:"],
        }])
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0].drive_letter, "E:, F:")
        self.assertTrue(devs[0].is_bootable)

    def test_container_id_correlates_compound_badusb_and_fires_rule(self):
        wd = WindowsDiscovery()
        cid = "{11111111-2222-3333-4444-555555555555}"
        hid = _make_device(
            vendor_id="2e8a", product_id="0005", serial_number="PICO-HID",
            device_class="Keyboard", device_type="HID",
            properties={"container_id": cid},
        )
        stor = _make_device(
            vendor_id="2e8a", product_id="0005", serial_number="PICO-DISK",
            device_class="Mass Storage", device_type="Storage", drive_letter="E:",
            properties={"container_id": cid},
        )
        wd._correlate_compound_badusb([hid, stor])
        self.assertIn("badusb_alert", hid.properties)
        self.assertEqual(hid.drive_letter, "E:")

        engine = ThreatRuleEngine()
        engine.process(hid)
        rule_names = {m.rule_name for m in hid.rule_matches}
        self.assertIn("High-Confidence BadUSB / Rubber Ducky", rule_names)
        self.assertIn("HID + Storage Compound Device", rule_names)
        self.assertEqual(RiskEngine.assess_risk(hid), "Critical")

    def test_recent_lnk_correlation_records_usb_files(self):
        wd = WindowsDiscovery()
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "secret.pdf.lnk"), "wb") as f:
                f.write(b"\x4c\x00\x00\x00" + "E:\\Confidential\\secret.pdf\x00".encode("utf-16le"))
            d = _make_device(device_class="Mass Storage", drive_letter="E:")
            wd._scan_recent_lnk_artifacts([d], recent_dir=tmpdir)
            self.assertTrue(any("E:\\Confidential\\secret.pdf" in x for x in d.properties.get("recent_files", [])))

    def test_keystroke_burst_detector_distinguishes_human_vs_ducky(self):
        det = KeystrokeBurstDetector(window_size=25, max_median_interval_s=0.025, cooldown_s=5.0)
        # Human typing (~150ms/key): should not alert
        for i in range(25):
            self.assertIsNone(det.record_timestamp(10.0 + i * 0.150))

        # Synthetic BadUSB burst (~5ms/key): should alert at key 25
        alert = None
        for i in range(25):
            alert = det.record_timestamp(20.0 + i * 0.005)
        self.assertIsNotNone(alert)
        self.assertGreater(alert["keys_per_sec"], 100.0)


# 9. LINUX DISCOVERY & CROSS-PLATFORM ENGINE TESTS

class TestLinuxDiscoveryAndEngines(unittest.TestCase):

    def test_linux_sysfs_classifies_compound_badusb_and_network(self):
        import glob as _glob
        ld = LinuxDiscovery()
        with tempfile.TemporaryDirectory() as tmpdir:
            # Compound BadUSB node 1-1 (use Windows-safe dir names and map via glob)
            p1 = os.path.join(tmpdir, "1-1")
            p1_i0 = os.path.join(p1, "iface0")
            p1_i1 = os.path.join(p1, "iface1")
            os.makedirs(p1_i0)
            os.makedirs(p1_i1)
            for k, v in [("idVendor", "2e8a"), ("idProduct", "0005"), ("serial", "PICO123"), ("manufacturer", "Raspberry Pi"), ("product", "Pico")]:
                with open(os.path.join(p1, k), "w", encoding="utf-8") as f:
                    f.write(v)
            with open(os.path.join(p1_i0, "bInterfaceClass"), "w") as f: f.write("03")
            with open(os.path.join(p1_i0, "bInterfaceProtocol"), "w") as f: f.write("01")
            with open(os.path.join(p1_i1, "bInterfaceClass"), "w") as f: f.write("08")

            # USB Network Adapter node 1-2
            p2 = os.path.join(tmpdir, "1-2")
            p2_i0 = os.path.join(p2, "iface0")
            os.makedirs(os.path.join(p2_i0, "net", "usb0"))
            for k, v in [("idVendor", "0bda"), ("idProduct", "8153"), ("serial", "NET123")]:
                with open(os.path.join(p2, k), "w", encoding="utf-8") as f:
                    f.write(v)
            with open(os.path.join(p2_i0, "bInterfaceClass"), "w") as f: f.write("02")

            real_glob = _glob.glob
            def _fake_glob(pattern):
                if pattern.endswith("1-1:*"):
                    return [p1_i0, p1_i1]
                if pattern.endswith("1-2:*"):
                    return [p2_i0]
                return real_glob(pattern)

            with patch("glob.glob", side_effect=_fake_glob):
                devs = ld._scan_sysfs(sysfs_root=tmpdir)
            self.assertEqual(len(devs), 2)
            pico = [d for d in devs if d.serial_number == "PICO123"][0]
            self.assertIn("badusb_alert", pico.properties)
            self.assertTrue(pico.properties.get("microcontroller_vid"))
            self.assertIsNotNone(pico.last_connect)

            net = [d for d in devs if d.serial_number == "NET123"][0]
            self.assertEqual(net.device_class, "Network Adapter")
            self.assertEqual(net.device_type, "Network Adapter")

    def test_linux_lsblk_mount_resolution_and_posix_payload_scan(self):
        ld = LinuxDiscovery()
        with tempfile.TemporaryDirectory() as mount_dir:
            with open(os.path.join(mount_dir, "steal.ps1"), "w", encoding="utf-8") as f:
                f.write("Invoke-Expression (DownloadString 'http://x')")

            d = _make_device(vendor_id="0781", product_id="5583", serial_number="SD1234", device_type="Storage")
            ld._apply_lsblk_json({
                "blockdevices": [{
                    "name": "sdb",
                    "tran": "usb",
                    "serial": "SD1234",
                    "model": "Ultra",
                    "size": 16000000000,
                    "children": [{
                        "name": "sdb1",
                        "mountpoints": [mount_dir],
                        "fstype": "vfat",
                        "partflags": "0x80",
                    }],
                }]
            }, [d])
            self.assertEqual(d.drive_letter, mount_dir)
            self.assertEqual(d.file_system, "vfat")
            self.assertTrue(d.is_bootable)
            self.assertEqual(PayloadDetector._normalize_mount_root("/media/user/USB"), "/media/user/USB")

            pd = PayloadDetector()
            pd.process(d)
            self.assertTrue(any("steal.ps1" in str(a) for a in d.payload_alerts))

    def test_linux_kernel_log_parser_reconstructs_timeline(self):
        ld = LinuxDiscovery()
        lines = [
            "2026-12-15T10:00:01+00:00 host kernel: usb 1-2: New USB device found, idVendor=0951, idProduct=1665, bcdDevice= 1.00",
            "2026-12-15T10:00:01+00:00 host kernel: usb 1-2: Product: DataTraveler 2.0",
            "2026-12-15T10:00:01+00:00 host kernel: usb 1-2: Manufacturer: Kingston",
            "2026-12-15T10:00:01+00:00 host kernel: usb 1-2: SerialNumber: 60A44C41",
            "2026-12-15T10:05:00+00:00 host kernel: usb 1-2: USB disconnect, device number 4",
        ]
        devs = ld._parse_kernel_logs(lines)
        self.assertEqual(len(devs), 1)
        d = devs[0]
        self.assertEqual(d.vendor_id, "0951")
        self.assertEqual(d.serial_number, "60A44C41")
        self.assertIsNotNone(d.first_connect)
        self.assertIsNotNone(d.last_removed)
        events = [e["event"] for e in d.properties.get("timeline", [])]
        self.assertTrue(any("FIRST_CONNECT" in ev for ev in events))
        self.assertTrue(any("REMOVED" in ev for ev in events))

    def test_linux_recently_used_xbel_correlation(self):
        ld = LinuxDiscovery()
        with tempfile.NamedTemporaryFile(suffix=".xbel", delete=False, mode="w", encoding="utf-8") as f:
            f.write('<xbel><bookmark href="file:///media/user/USB/secret%20doc.pdf"/></xbel>')
            xbel_path = f.name
        try:
            d = _make_device(drive_letter="/media/user/USB", device_type="Storage")
            ld._scan_recently_used([d], xbel_paths=[xbel_path])
            self.assertIn("/media/user/USB/secret doc.pdf", d.properties.get("recent_files", []))
        finally:
            os.unlink(xbel_path)

    def test_linux_network_interface_lookup(self):
        net_eng = NetworkIntelEngine()
        with tempfile.TemporaryDirectory() as tmpdir:
            iface_dev = os.path.join(tmpdir, "usb0", "device")
            os.makedirs(iface_dev)
            with open(os.path.join(iface_dev, "idVendor"), "w") as f: f.write("0bda")
            with open(os.path.join(iface_dev, "idProduct"), "w") as f: f.write("8153")
            d = _make_device(vendor_id="0bda", product_id="8153", device_class="Network Adapter")
            self.assertEqual(net_eng._find_associated_interface_linux(d, net_root=tmpdir), "usb0")


# 10. PHASE 1 EVIDENCE INTEGRITY & CASE ISOLATION TESTS

class TestPhase1EvidenceIntegrity(unittest.TestCase):

    def test_case_id_and_canonical_evidence_hash(self):
        cid = generate_case_id()
        self.assertTrue(cid.startswith("AEGIS-"))

        d = _make_device(
            case_id=cid,
            first_connect=datetime(2026, 12, 16, 10, 0, 0),
            last_connect=datetime(2026, 12, 16, 10, 5, 0),
        )
        h1 = FingerprintService.calculate_evidence_hash(d)
        h2 = FingerprintService.calculate_evidence_hash(d)
        self.assertEqual(len(h1), 64)
        self.assertEqual(h1, h2)

        d.anomaly_alerts.append("NEW_HARDWARE: test")
        h3 = FingerprintService.calculate_evidence_hash(d)
        self.assertNotEqual(h1, h3)

    def test_manifest_records_artifacts_sha256_and_warnings(self):
        import json
        with tempfile.TemporaryDirectory() as case_dir:
            report_path = os.path.join(case_dir, "report.txt")
            with open(report_path, "w", encoding="utf-8") as f:
                f.write("forensic-evidence")

            manifest = ChainOfCustodyManifest(
                case_id="AEGIS-TEST-001",
                examiner="analyst1",
                case_dir=case_dir,
                read_only_checked=True,
            )
            manifest.add_warning("WRITE_RISK: Volume E:\\ is read-write")
            d = _make_device(case_id="AEGIS-TEST-001")
            d.evidence_hash = FingerprintService.calculate_evidence_hash(d)
            manifest.set_devices([d])
            manifest.add_artifact("txt_report", report_path)

            out_path = os.path.join(case_dir, "case_manifest.json")
            manifest.write(out_path)
            with open(out_path, encoding="utf-8") as f:
                saved = json.load(f)

            self.assertEqual(saved["case_id"], "AEGIS-TEST-001")
            self.assertEqual(saved["examiner"], "analyst1")
            self.assertEqual(len(saved["artifacts"]), 1)
            self.assertEqual(saved["artifacts"][0]["sha256"], sha256_file(report_path))
            self.assertIn("WRITE_RISK", saved["collection_warnings"][0])

    def test_case_manager_isolated_db_and_legacy_migration(self):
        with tempfile.TemporaryDirectory() as case_dir:
            db_path = os.path.join(case_dir, "legacy.db")
            # Simulate a legacy DB missing case_id and evidence_hash columns
            with closing(sqlite3.connect(db_path)) as conn:
                with conn:
                    conn.execute(
                        "CREATE TABLE devices (serial TEXT PRIMARY KEY, vid TEXT, pid TEXT, "
                        "vendor_name TEXT, friendly_name TEXT, first_seen TIMESTAMP, "
                        "last_seen TIMESTAMP, risk_score INTEGER)"
                    )

            cm = CaseManager(db_path=db_path)
            d = _make_device(serial_number="MIGRATE-001", case_id="AEGIS-CASE-99")
            d.evidence_hash = FingerprintService.calculate_evidence_hash(d)
            cm.record_scan([d], case_id="AEGIS-CASE-99", examiner="examinerA")

            with closing(sqlite3.connect(db_path)) as conn:
                row = conn.execute(
                    "SELECT case_id, evidence_hash FROM devices WHERE serial=?", ("MIGRATE-001",)
                ).fetchone()
                case_row = conn.execute(
                    "SELECT examiner FROM cases WHERE case_id=?", ("AEGIS-CASE-99",)
                ).fetchone()
            self.assertEqual(row, ("AEGIS-CASE-99", d.evidence_hash))
            self.assertEqual(case_row, ("examinerA",))

    def test_file_forensics_and_baseline_respect_isolated_case_dir(self):
        with tempfile.TemporaryDirectory() as case_dir, tempfile.TemporaryDirectory() as usb_dir:
            sample = os.path.join(usb_dir, "dropper.ps1")
            with open(sample, "w", encoding="utf-8") as f:
                f.write("Invoke-Expression 'calc'")

            q_dir = os.path.join(case_dir, "quarantine")
            ff = FileForensics(quarantine_dir=q_dir)
            d = _make_device(device_class="Mass Storage", drive_letter=usb_dir)
            ff.process(d)

            self.assertEqual(len(d.file_forensics), 1)
            qpath = d.file_forensics[0].get("quarantine_path")
            self.assertIsNotNone(qpath)
            self.assertTrue(os.path.abspath(qpath).startswith(os.path.abspath(q_dir)))
            self.assertTrue(os.path.exists(qpath + ".meta.json"))

            bl_path = os.path.join(case_dir, "baseline.json")
            bl = BehavioralBaseline(json_file=bl_path)
            bl.update(d)
            self.assertTrue(os.path.exists(bl_path))

    def test_read_only_check_and_html_report_integrity_fields(self):
        d = _make_device(drive_letter="E:")
        d.evidence_hash = "ab" * 32
        with patch("scanner.core.custody.is_volume_read_only", return_value=False):
            warns = check_read_only_volumes([d])
        self.assertTrue(any("WRITE_RISK" in w for w in warns))

        html = Renderer.render_html(
            [d], case_id="AEGIS-HTML-1", examiner="lead_dfir", collection_warnings=warns
        )
        self.assertIn("AEGIS-HTML-1", html)
        self.assertIn("lead_dfir", html)
        self.assertIn("ab" * 32, html)
        self.assertIn("WRITE_RISK", html)


# 11. PHASE 2 WINDOWS ARTIFACT PARSERS (SETUPAPI / EVTX / PROPERTIES / TIMELINE)

class TestPhase2WindowsArtifacts(unittest.TestCase):

    def test_parse_filetime_bytes_and_setupapi_lines(self):
        import struct
        # 2026-01-01T00:00:00Z in Windows FILETIME: (1767225600 + 11644473600) * 10_000_000
        ft = (1767225600 + 11644473600) * 10_000_000
        dt = parse_filetime_bytes(struct.pack("<Q", ft))
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)

        parser = WindowsArtifactParser()
        lines = [
            ">>>  [Device Install (Hardware initiated) - USB\\VID_0951&PID_1665\\60A44C41]",
            ">>>  Section start 2026/12/10 09:15:30.123",
            "     cmd: C:\\WINDOWS\\system32\\rundll32.exe",
            "<<<  [Exit status: SUCCESS]",
        ]
        recs = parser.parse_setupapi_lines(lines)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["vid"], "0951")
        self.assertEqual(recs[0]["pid"], "1665")
        self.assertEqual(recs[0]["serial"], "60A44C41")

    def test_evtx_xml_parsers_and_multi_source_timeline_confidence(self):
        parser = WindowsArtifactParser()
        df_xml = """<Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>2003</EventID><TimeCreated SystemTime="2026-12-13T10:00:00.000Z"/></System>
            <UserData><UMDFHostAdd><InstanceId>USB\\VID_0951&amp;PID_1665\\60A44C41</InstanceId></UMDFHostAdd></UserData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>2100</EventID><TimeCreated SystemTime="2026-12-13T10:30:00.000Z"/></System>
            <UserData><UMDFHostRemove><InstanceId>USB\\VID_0951&amp;PID_1665\\60A44C41</InstanceId></UMDFHostRemove></UserData>
          </Event>
        </Events>"""
        part_xml = """<Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>1006</EventID><TimeCreated SystemTime="2026-12-13T10:00:02.000Z"/></System>
            <EventData>
              <Data Name="SerialNumber">60A44C41</Data>
              <Data Name="Capacity">32212254720</Data>
              <Data Name="PartitionStyle">1</Data>
              <Data Name="Model">DataTraveler 2.0</Data>
            </EventData>
          </Event>
        </Events>"""
        sec_xml = """<Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>6416</EventID><TimeCreated SystemTime="2026-12-13T10:00:01.000Z"/></System>
            <EventData>
              <Data Name="SubjectDomainName">WORKGROUP</Data>
              <Data Name="SubjectUserName">soumit</Data>
              <Data Name="DeviceId">USB\\VID_0951&amp;PID_1665\\60A44C41</Data>
            </EventData>
          </Event>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>4663</EventID><TimeCreated SystemTime="2026-12-13T10:05:00.000Z"/></System>
            <EventData>
              <Data Name="SubjectDomainName">WORKGROUP</Data>
              <Data Name="SubjectUserName">soumit</Data>
              <Data Name="ObjectName">E:\\secrets.docx</Data>
              <Data Name="AccessMask">0x2</Data>
            </EventData>
          </Event>
        </Events>"""

        df_recs = parser.parse_driver_frameworks_xml(df_xml)
        part_recs = parser.parse_partition_diagnostic_xml(part_xml)
        sec_recogs, sec_writes = parser.parse_security_events_xml(sec_xml)
        setup_recs = parser.parse_setupapi_lines([
            ">>>  [Device Install (Hardware initiated) - USB\\VID_0951&PID_1665\\60A44C41]",
            ">>>  Section start 2026/12/10 08:00:00.000",
        ])

        d = _make_device(
            vendor_id="0951",
            product_id="1665",
            serial_number="60A44C41",
            friendly_name="Kingston DataTraveler 2.0",
            drive_letter="E:",
        )
        parser.enrich_devices(
            [d],
            setupapi_records=setup_recs,
            df_records=df_recs,
            part_records=part_recs,
            sec_recognitions=sec_recogs,
            sec_writes=sec_writes,
            query_live_logs=False,
        )

        self.assertEqual(d.size, "30.0 GB")
        self.assertEqual(d.properties.get("partition_style"), "GPT")
        self.assertIsNotNone(d.first_connect)
        self.assertIsNotNone(d.last_removed)
        self.assertIn("WORKGROUP\\soumit", d.properties.get("users", []))
        self.assertTrue(any("SECURITY_4663" in a for a in d.properties.get("exfiltration_alerts", [])))
        self.assertEqual(d.properties.get("confidence_score"), 100)
        tl_events = [e["event"] for e in d.properties.get("timeline", [])]
        self.assertTrue(any("FIRST_INSTALL (setupapi)" in e for e in tl_events))
        self.assertTrue(any("ARRIVAL (evtx 2003)" in e for e in tl_events))
        self.assertTrue(any("REMOVAL (evtx 2100)" in e for e in tl_events))


# 12. PHASE 3 USER ATTRIBUTION & POST-REMOVAL ARTIFACT TESTS

def _build_test_lnk(local_path: str, volume_serial: int = 0xDEADBEEF, label: str = "PENDRIVE",
                    arguments: str = "", machine_id: str = "LAB-PC01") -> bytes:
    """Construct a minimal valid [MS-SHLLINK] binary payload for unit testing."""
    import struct
    clsid = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
    flags = 0x02  # HasLinkInfo
    if arguments:
        flags |= 0x20  # HasArguments
    header = struct.pack("<I", 0x4C) + clsid + struct.pack("<I", flags) + (b"\x00" * 52)

    # VolumeID (DriveType = 2 = DRIVE_REMOVABLE)
    lbl_bytes = label.encode("latin-1") + b"\x00"
    vol_id_hdr_size = 16
    vol_id = struct.pack("<IIII", vol_id_hdr_size + len(lbl_bytes), 2, volume_serial, vol_id_hdr_size) + lbl_bytes

    # LinkInfo
    li_hdr_size = 28
    vol_id_off = li_hdr_size
    base_path_bytes = local_path.encode("latin-1") + b"\x00"
    base_path_off = vol_id_off + len(vol_id)
    li_size = base_path_off + len(base_path_bytes) + 1
    li_hdr = struct.pack("<IIIIIII", li_size, li_hdr_size, 0x01, vol_id_off, base_path_off, 0, li_size - 1)
    link_info = li_hdr + vol_id + base_path_bytes + b"\x00"

    str_data = b""
    if arguments:
        arg_b = arguments.encode("latin-1")
        str_data = struct.pack("<H", len(arg_b)) + arg_b

    # TrackerDataBlock (0xA0000003)
    mach_b = machine_id.encode("latin-1")[:16].ljust(16, b"\x00")
    tracker = struct.pack("<IIII", 96, 0xA0000003, 88, 0) + mach_b + (b"\x00" * 64)
    term = struct.pack("<I", 0)
    return header + link_info + str_data + tracker + term


class TestPhase3UserAndPostRemovalArtifacts(unittest.TestCase):

    def test_mountpoints2_and_portable_device_attribution(self):
        analyzer = WindowsUserArtifactAnalyzer()
        d = _make_device(
            vendor_id="0781",
            product_id="5583",
            serial_number="4C5300012345",
            friendly_name="USB Device",
        )
        guid = "{aaaa1111-2222-3333-4444-555566667777}"
        mounted_vols = {guid: "\\??\\usbstor#disk&ven_sandisk#4c5300012345&0#{53f56307}"}
        sid_to_guids = {"S-1-5-21-1001": [guid]}
        sid_to_user = {"S-1-5-21-1001": "soumit"}
        portable = {"swd#wpdbusenum#_??_usb#4c5300012345": "Pixel 9 Pro"}

        analyzer.correlate_mountpoints2([d], mounted_vols, sid_to_guids, sid_to_user, portable)
        self.assertIn("soumit", d.properties.get("users", []))
        self.assertEqual(d.properties.get("first_user"), "soumit")
        self.assertIn(guid, d.properties.get("volume_guids", []))
        self.assertEqual(d.friendly_name, "Pixel 9 Pro")

    def test_binary_lnk_parser_and_jumplist_extraction(self):
        raw_lnk = _build_test_lnk(
            "E:\\Invoices\\payload.lnk",
            volume_serial=0xCAFEBABE,
            label="WORK_USB",
            arguments="-ExecutionPolicy Bypass powershell.exe -enc SQBFAFgA",
            machine_id="FORENSIC-WS",
        )
        parsed = parse_lnk_binary(raw_lnk, lnk_name="payload.lnk")
        self.assertIsNotNone(parsed)
        self.assertTrue(parsed["is_removable"])
        self.assertEqual(parsed["volume_serial"], "CAFEBABE")
        self.assertEqual(parsed["volume_label"], "WORK_USB")
        self.assertEqual(parsed["local_base_path"], "E:\\Invoices\\payload.lnk")
        self.assertEqual(parsed["machine_id"], "FORENSIC-WS")

        analyzer = WindowsUserArtifactAnalyzer()
        d = _make_device(device_class="Mass Storage", device_type="Storage", drive_letter="E:")
        with tempfile.TemporaryDirectory() as recent_dir:
            with open(os.path.join(recent_dir, "payload.lnk"), "wb") as f:
                f.write(raw_lnk)
            auto_dir = os.path.join(recent_dir, "AutomaticDestinations")
            os.makedirs(auto_dir)
            with open(os.path.join(auto_dir, "1b4dd67f29cb1962.automaticDestinations-ms"), "wb") as jf:
                jf.write(b"\x00" * 128 + _build_test_lnk("E:\\Secret\\notes.txt", volume_serial=0xCAFEBABE))
            analyzer.correlate_lnk_and_jumplists([d], recent_dir=recent_dir)

        self.assertIn("CAFEBABE", d.properties.get("volume_serials", []))
        self.assertIn("FORENSIC-WS", d.properties.get("lnk_machine_ids", []))
        self.assertTrue(any("notes.txt" in r for r in d.properties.get("recent_files", [])))
        self.assertTrue(len(d.properties.get("lnk_suspicious_targets", [])) > 0)

    def test_prefetch_and_usn_burst_trigger_exfiltration_rules(self):
        analyzer = WindowsUserArtifactAnalyzer()
        guid = "{12345678-1234-1234-1234-1234567890ab}"
        d = _make_device(
            device_class="Mass Storage",
            device_type="Storage",
            drive_letter="E:",
            properties={"volume_guids": [guid], "users": ["soumit"]},
        )

        # Uncompressed SCCA Prefetch fixture referencing Volume GUID
        with tempfile.TemporaryDirectory() as pf_dir:
            pf_path = os.path.join(pf_dir, "MIMIKATZ.EXE-1234ABCD.pf")
            with open(pf_path, "wb") as pf:
                pf.write(b"\x17\x00\x00\x00SCCA" + f"\\VOLUME{guid}\\TOOLS\\MIMIKATZ.EXE\x00".encode("utf-16le"))
            refs = analyzer.extract_prefetch_references(pf_dir=pf_dir)
            analyzer.apply_prefetch_references([d], refs)

        self.assertTrue(any("MIMIKATZ.EXE" in x for x in d.properties.get("executed_from_usb", [])))

        # Simulated `fsutil usn readjournal E: csv` burst
        usn_lines = [
            f"{i},\"doc_{i}.pdf\",0x80000100,File Create | Data Extend,2026-12-17 10:00:0{i % 9}"
            for i in range(30)
        ]
        alert = analyzer.parse_usn_journal_lines(usn_lines, "E:")
        self.assertIsNotNone(alert)
        d.properties.setdefault("exfiltration_alerts", []).append(alert)

        engine = ThreatRuleEngine()
        engine.process(d)
        names = {m.rule_name for m in d.rule_matches}
        self.assertIn("Mass File Exfiltration", names)
        self.assertIn("Exfiltration with Known User", names)
        self.assertEqual(RiskEngine.assess_risk(d), "Critical")


# 13. PHASE 4 DEEP BINARY INSPECTION, QUARANTINE, & OFFLINE MODE TESTS

class TestPhase4DeepForensicsAndOffline(unittest.TestCase):

    def test_pe_header_analysis_extracts_compile_time(self):
        import struct
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
            # DOS header pointing e_lfanew=0x40 -> PE\0\0 + COFF (TimeDateStamp=1700000000) + OptionalHeader (PE32)
            dos = bytearray(0x40)
            dos[0:2] = b"MZ"
            struct.pack_into("<I", dos, 0x3C, 0x40)
            coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x014C, 1, 1700000000, 0, 0, 0xE0, 0x0102)
            opt = bytearray(0xE0)
            struct.pack_into("<H", opt, 0, 0x10B)  # PE32
            struct.pack_into("<II", opt, 96 + 32, 0x2000, 128)  # Security directory present
            tf.write(bytes(dos) + coff + bytes(opt))
            pe_path = tf.name
        try:
            info = analyze_pe_file(pe_path)
            self.assertIsNotNone(info)
            self.assertTrue(info["has_cert_table"])
            self.assertTrue(info["compile_time_utc"].startswith("2023-11-14"))
        finally:
            os.unlink(pe_path)

    def test_office_macro_and_iso_detection_plus_quarantine(self):
        import json
        import zipfile
        with tempfile.TemporaryDirectory() as usb_dir, tempfile.TemporaryDirectory() as q_dir:
            docm_path = os.path.join(usb_dir, "invoice.docm")
            with zipfile.ZipFile(docm_path, "w") as zf:
                zf.writestr("word/vbaProject.bin", b"\x00AutoOpen\x00WScript.Shell\x00")

            iso_path = os.path.join(usb_dir, "update.iso")
            with open(iso_path, "wb") as f:
                f.write(b"\x00" * 32768 + b"CD001\x01payload.exe;1")

            self.assertTrue(any("vba" in h.lower() for h in inspect_office_macros(docm_path)))
            self.assertTrue(any(".exe" in h.lower() for h in inspect_iso_container(iso_path)))

            d = _make_device(device_class="Mass Storage", device_type="Storage", drive_letter=usb_dir)
            pd = PayloadDetector()
            pd.process(d)
            self.assertTrue(any("invoice.docm" in str(a) for a in d.payload_alerts))
            self.assertTrue(any("update.iso" in str(a) for a in d.payload_alerts))

            ff = FileForensics(quarantine_dir=q_dir)
            ff.process(d)
            self.assertEqual(len(d.file_forensics), 2)
            for rec in d.file_forensics:
                self.assertTrue(rec["suspicious"])
                qp = rec.get("quarantine_path")
                self.assertTrue(qp and os.path.exists(qp))
                with open(qp + ".meta.json", encoding="utf-8") as mf:
                    meta = json.load(mf)
                self.assertEqual(meta["sha256"], rec["sha256"])

    def test_offline_evidence_discovery_setupapi_and_recent_lnk(self):
        with tempfile.TemporaryDirectory() as ev_dir:
            inf_dir = os.path.join(ev_dir, "Windows", "INF")
            recent_dir = os.path.join(ev_dir, "Users", "alice", "AppData", "Roaming", "Microsoft", "Windows", "Recent")
            os.makedirs(inf_dir)
            os.makedirs(recent_dir)

            with open(os.path.join(inf_dir, "setupapi.dev.log"), "w", encoding="utf-8") as f:
                f.write(
                    ">>>  [Device Install (Hardware initiated) - USB\\VID_0781&PID_5583\\OFFLINE001]\n"
                    ">>>  Section start 2026/12/01 11:00:00.000\n"
                )
            # Create a dummy .evtx file to verify graceful warning when python-evtx isn't installed
            with open(os.path.join(ev_dir, "Security.evtx"), "wb") as f:
                f.write(b"ElfFile\x00")
            with open(os.path.join(recent_dir, "exfil.lnk"), "wb") as f:
                f.write(_build_test_lnk("E:\\exfil\\dump.zip", volume_serial=0x11223344))

            disc = OfflineEvidenceDiscovery(ev_dir)
            devs = disc.scan()
            self.assertEqual(len(devs), 1)
            self.assertEqual(devs[0].vendor_id, "0781")
            self.assertEqual(devs[0].serial_number, "OFFLINE001")
            self.assertIsNotNone(devs[0].first_connect)
            self.assertTrue(any("FIRST_INSTALL (setupapi)" in e["event"] for e in devs[0].properties.get("timeline", [])))


if __name__ == "__main__":
    print("=" * 60)
    print("  AegisUSB — Full Test Suite")
    print("=" * 60)
    unittest.main(verbosity=2)
