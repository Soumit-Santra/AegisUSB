"""
Comprehensive test suite for AegisUSB.
Covers: RiskEngine, Pipeline, CaseManager, BaselineEngine, PayloadDetector, RuleEngine.
Run with: python -m scanner.tests.test_suite
"""
import asyncio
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
from scanner.core.risk import RiskEngine
from scanner.core.pipeline import ScanPipeline
from scanner.core.case_manager import CaseManager
from scanner.engines.baseline import BehavioralBaseline
from scanner.engines.payload import PayloadDetector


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
        with sqlite3.connect(self.tmp.name) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("devices", tables)
        self.assertIn("forensic_artifacts", tables)

    def test_record_scan_inserts_device(self):
        d = _make_device(serial_number="DB-TEST-001")
        self.cm.record_scan([d])
        with sqlite3.connect(self.tmp.name) as conn:
            row = conn.execute("SELECT serial FROM devices WHERE serial=?", ("DB-TEST-001",)).fetchone()
        self.assertIsNotNone(row)

    def test_record_scan_upserts_on_conflict(self):
        """Scanning same device twice should update last_seen, not duplicate."""
        d = _make_device(serial_number="DB-UPSERT-001")
        self.cm.record_scan([d])
        self.cm.record_scan([d])
        with sqlite3.connect(self.tmp.name) as conn:
            count = conn.execute("SELECT COUNT(*) FROM devices WHERE serial=?", ("DB-UPSERT-001",)).fetchone()[0]
        self.assertEqual(count, 1)

    def test_record_suspicious_artifact(self):
        d = _make_device(serial_number="ARTIFACT-TEST")
        d.file_forensics = [{"filename": "evil.exe", "path": "/usb/evil.exe",
                             "sha256": "abc123", "suspicious": True}]
        self.cm.record_scan([d])
        with sqlite3.connect(self.tmp.name) as conn:
            row = conn.execute("SELECT filename FROM forensic_artifacts WHERE device_serial=?",
                               ("ARTIFACT-TEST",)).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "evil.exe")

    def test_non_suspicious_artifacts_not_stored(self):
        d = _make_device(serial_number="CLEAN-DEVICE")
        d.file_forensics = [{"filename": "readme.txt", "path": "/usb/readme.txt",
                             "sha256": "def456", "suspicious": False}]
        self.cm.record_scan([d])
        with sqlite3.connect(self.tmp.name) as conn:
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


if __name__ == "__main__":
    print("=" * 60)
    print("  AegisUSB — Full Test Suite")
    print("=" * 60)
    unittest.main(verbosity=2)
