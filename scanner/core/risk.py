"""
AegisUSB Core: Forensic Risk Assessment Engine.

Implements a weighted heuristic scoring system to evaluate the threat level
of USB devices based on hardware, behavioral, and forensic signals.
"""
from typing import List, Dict, Any, Optional
import logging
from .device import USBDevice

log = logging.getLogger("scanner")

class RiskEngine:
    """
    Heuristic threat assessment engine.
    
    Calculates a qualitative risk level (Low, Medium, High, Critical) by
    correlating multiple security signals and promoting severity based on
    explicit threat rule matches.
    """

    # WEIGHTS
    WEIGHTS = {
        "is_bootable": 15,
        "mass_storage": 5,
        "unknown_vendor": 10,
        "new_hardware": 20,
        "unsanctioned_time": 25,
        "suspicious_files": 40,
        "process_correlation": 35,
        "network_anomaly": 50,
        "memory_anomaly": 60,
        "exfiltration_alert": 45
    }

    @staticmethod
    def assess_risk(device: USBDevice) -> str:
        """
        Evaluate the cumulative risk score for a single USB device.
        
        Analyzes hardware traits, behavioral anomalies, and forensic hits
        to determine the final reported risk level.
        """
        score = 0
        
        # 1. Base Hardware Scoring
        if device.is_bootable: score += RiskEngine.WEIGHTS["is_bootable"]
        if device.device_class == "Mass Storage": score += RiskEngine.WEIGHTS["mass_storage"]
        if not device.vendor_name or device.vendor_name == "Unknown": 
            score += RiskEngine.WEIGHTS["unknown_vendor"]

        # 2. Behavioral & Anomaly Scoring
        if device.anomaly_alerts:
            for alert in device.anomaly_alerts:
                if "NEW_HARDWARE" in alert: score += RiskEngine.WEIGHTS["new_hardware"]
                if "UNAUTHORIZED_TIME" in alert: score += RiskEngine.WEIGHTS["unsanctioned_time"]

        # 3. Payload & Forensics Scoring
        if device.payload_alerts:
            score += RiskEngine.WEIGHTS["suspicious_files"]
        
        # 4. Process Correlation
        if device.process_alerts:
            score += RiskEngine.WEIGHTS["process_correlation"]

        # 5. Network & Memory (The "Elite" Layers)
        if getattr(device, "network_alerts", None):
            score += RiskEngine.WEIGHTS["network_anomaly"]
        if getattr(device, "memory_alerts", None):
            score += RiskEngine.WEIGHTS["memory_anomaly"]

        # 6. Exfiltration Signals
        if device.properties and device.properties.get("exfiltration_alerts"):
            score += RiskEngine.WEIGHTS["exfiltration_alert"]

        # 7. Initial score calculation
        if score >= 70: heuristic = "Critical"
        elif score >= 40: heuristic = "High"
        elif score >= 20: heuristic = "Medium"
        else: heuristic = "Low"

        # 8. RULE PROMOTION (Fixes Contradiction)
        # If a high-confidence threat rule fired, the risk MUST be promoted.
        _SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        rule_severity = None
        if device.rule_matches:
            for match in device.rule_matches:
                sev = getattr(match, "severity", "Info")
                if rule_severity is None or _SEV_ORDER.get(sev, 99) < _SEV_ORDER.get(rule_severity, 99):
                    rule_severity = sev

        # If rule severity is worse than heuristic, promote it.
        if rule_severity and _SEV_ORDER.get(rule_severity, 99) < _SEV_ORDER.get(heuristic, 99):
            log.debug(f"Risk Promotion: {heuristic} -> {rule_severity} due to Threat Rule hit.")
            return rule_severity
        
        return heuristic
