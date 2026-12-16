import unittest
from scanner.core.device import USBDevice
from scanner.core.risk import RiskEngine


class TestRiskEngine(unittest.TestCase):
    def setUp(self):
        self.device = USBDevice(
            vendor_id="054C",
            product_id="09C2",
            serial_number="SONY123",
            friendly_name="Sony USB Flash",
            vendor_name="Sony Corporation",
        )

    def test_low_risk_default(self):
        self.device.risk_level = RiskEngine.assess_risk(self.device)
        self.assertEqual(self.device.risk_level, "Low")

    def test_high_risk_alerts(self):
        self.device.anomaly_alerts = ["UNAUTHORIZED_TIME: connected at 02:00"]
        self.device.risk_level = RiskEngine.assess_risk(self.device)
        self.assertEqual(self.device.risk_level, "Medium")

    def test_critical_risk_threats(self):
        class MockRule:
            def __init__(self, severity):
                self.severity = severity

        self.device.rule_matches = [MockRule("Critical")]
        self.device.risk_level = RiskEngine.assess_risk(self.device)
        self.assertEqual(self.device.risk_level, "Critical")


if __name__ == "__main__":
    unittest.main()
