"""
AegisUSB Rules: Threat Detection Rule Engine.

Implements a flexible, JSON-based rule engine for identifying complex threat
patterns by evaluating device metadata against multiple security conditions.
"""
import os
import json
import re
import threading
import logging
from typing import List, Dict, Any, Optional
from ..core.device import USBDevice

log = logging.getLogger("scanner")

_BUILTIN_RULES: List[Dict[str, Any]] = [
    #  Exfiltration 
    {
        "rule_name":   "Mass File Exfiltration",
        "description": "Large number of files written to USB storage device.",
        "severity":    "Critical",
        "tags":        ["exfiltration", "T1052.001"],
        "match":       "all",
        "conditions": [
            {"field": "properties.exfiltration_alerts", "op": "exists"},
            {"field": "device_type",                    "op": "equals", "value": "Storage"},
        ],
    },
    {
        "rule_name":   "Suspicious Write Activity",
        "description": "Moderate file write burst to USB — possible data staging.",
        "severity":    "High",
        "tags":        ["exfiltration", "T1052.001"],
        "match":       "all",
        "conditions": [
            {"field": "properties.exfiltration_alerts", "op": "exists"},
        ],
    },
    #  BadUSB / HID injection 
    {
        "rule_name":   "High-Confidence BadUSB / Rubber Ducky",
        "description": "Known BadUSB or programmable HID injection hardware signature detected.",
        "severity":    "Critical",
        "tags":        ["badusb", "T1200", "initial-access"],
        "match":       "any",
        "conditions": [
            {"field": "vendor_id", "op": "equals", "value": "1a86"}, # Rubber Ducky / CH340 clones
            {"field": "vendor_id", "op": "equals", "value": "04d9"}, # Holtek (BadUSB source)
            {"field": "vendor_id", "op": "equals", "value": "239a"}, # Adafruit (Attack tool platform)
            {"field": "vendor_id", "op": "equals", "value": "2e8a"}, # Raspberry Pi Pico (RP2040 BadUSB)
            {"field": "vendor_id", "op": "equals", "value": "16c0"}, # Teensy / VOTI
            {"field": "vendor_id", "op": "equals", "value": "2341"}, # Arduino
            {"field": "vendor_id", "op": "equals", "value": "1b4f"}, # SparkFun
            {"field": "vendor_id", "op": "equals", "value": "303a"}, # Espressif
        ],
    },
    {
        "rule_name":   "HID + Storage Compound Device",
        "description": "Device presents as both HID and mass-storage — possible BadUSB exfiltration or payload tool.",
        "severity":    "Critical",
        "tags":        ["badusb", "defense-evasion", "T1052.001"],
        "match":       "any",
        "conditions": [
            {"field": "properties.badusb_alert", "op": "exists"},
            {"field": "properties.compound_classes", "op": "exists"},
        ],
    },
    {
        "rule_name":   "Suspicious HID Host Controller",
        "description": "Host Controller identifying as a generic HID — possible keystroke injection.",
        "severity":    "High",
        "tags":        ["badusb", "T1200"],
        "match":       "all",
        "conditions": [
            {"field": "vendor_name",    "op": "contains", "value": "Standard USB Host Controller"},
            {"field": "device_class",   "op": "equals",   "value": "Keyboard"},
        ],
    },
    #  Bootable device 
    {
        "rule_name":   "Bootable USB Detected",
        "description": "USB device contains a bootable partition — possible BIOS-level attack.",
        "severity":    "High",
        "tags":        ["bootkit", "T1542.001", "persistence"],
        "match":       "all",
        "conditions": [
            {"field": "is_bootable", "op": "is_true"},
        ],
    },
    #  Unknown/unrecognised device 
    {
        "rule_name":   "Unknown Vendor Device",
        "description": "USB device reports no recognised vendor — possible counterfeit or covert hardware.",
        "severity":    "Medium",
        "tags":        ["unknown-hardware", "supply-chain"],
        "match":       "all",
        "conditions": [
            {"field": "vendor_name",  "op": "not_exists"},
            {"field": "device_class", "op": "equals", "value": "Mass Storage"},
        ],
    },
    {
        "rule_name":   "No Serial Number",
        "description": "Mass-storage device reports no serial — may indicate cloned or covert hardware.",
        "severity":    "Medium",
        "tags":        ["unknown-hardware"],
        "match":       "all",
        "conditions": [
            {"field": "serial_number", "op": "not_exists"},
            {"field": "device_type",   "op": "equals", "value": "Storage"},
        ],
    },
    #  User & timeline correlation 
    {
        "rule_name":   "Multiple Users Accessed Device",
        "description": "USB device was accessed by more than one user account.",
        "severity":    "Medium",
        "tags":        ["lateral-movement", "T1078"],
        "match":       "all",
        "conditions": [
            {"field": "properties.users", "op": "length_gt", "value": 1},
        ],
    },
    {
        "rule_name":   "Exfiltration with Known User",
        "description": "File copy detected and a specific user account is attributed.",
        "severity":    "Critical",
        "tags":        ["exfiltration", "attribution", "T1052.001"],
        "match":       "all",
        "conditions": [
            {"field": "properties.exfiltration_alerts", "op": "exists"},
            {"field": "properties.users",               "op": "exists"},
        ],
    },
    #  Microcontroller / attack tool platform 
    {
        "rule_name":   "Microcontroller / Attack Platform",
        "description": "Raspberry Pi, Arduino, or similar device — possible covert compute node.",
        "severity":    "High",
        "tags":        ["T1200", "covert-hardware"],
        "match":       "all",
        "conditions": [
            {"field": "device_type", "op": "equals", "value": "Microcontroller"},
        ],
    },
    #  Network adapter 
    {
        "rule_name":   "USB Network Adapter",
        "description": "USB network/wireless adapter — possible covert C2 channel.",
        "severity":    "Medium",
        "tags":        ["network", "T1572", "C2"],
        "match":       "all",
        "conditions": [
            {"field": "device_type", "op": "equals", "value": "Network Adapter"},
        ],
    },
    #  High overall risk 
    {
        "rule_name":   "High Risk Device",
        "description": "Device scored High on the built-in risk scorer.",
        "severity":    "High",
        "tags":        ["general"],
        "match":       "all",
        "conditions": [
            {"field": "risk_level", "op": "equals", "value": "High"},
        ],
    },
]

_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

class RuleMatch:
    """
    Data structure representing a triggered security rule.
    
    Contains the metadata of the fired rule and the specific conditions that
    were met to trigger the alert.
    """
    def __init__(self, rule_name: str, description: str, severity: str, 
                 tags: List[str], matched_conditions: List[str]):
        self.rule_name = rule_name
        self.description = description
        self.severity = severity
        self.tags = tags
        self.matched_conditions = matched_conditions

def _get_field(device: USBDevice, field_path: str) -> Any:
    parts = field_path.split(".", 1)
    root  = parts[0]
    value = getattr(device, root, None)

    if len(parts) == 1:
        return value

    sub_path = parts[1]
    if not isinstance(value, dict):
        return None

    for key in sub_path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value

def _eval_condition(device: USBDevice, cond: Dict[str, Any]) -> bool:
    field = cond.get("field", "")
    op    = cond.get("op",    "exists")
    expected = cond.get("value")
    actual = _get_field(device, field)

    if op == "exists":
        if actual is None: return False
        if isinstance(actual, (list, dict, str)): return len(actual) > 0
        return True
    if op == "not_exists":
        if actual is None: return True
        if isinstance(actual, (list, dict, str)): return len(actual) == 0
        return False
    if op == "is_true": return bool(actual)
    if op == "is_false": return not bool(actual)
    if op == "equals":
        if actual is None: return False
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.lower() == expected.lower()
        return actual == expected
    if op == "not_equals":
        if actual is None: return expected is not None
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.lower() != expected.lower()
        return actual != expected
    if op == "contains":
        if actual is None: return False
        if isinstance(actual, list):
            if isinstance(expected, str):
                return any(expected.lower() in str(item).lower() for item in actual)
            return expected in actual
        if isinstance(actual, str):
            return str(expected).lower() in actual.lower()
        return False
    if op == "not_contains":
        return not _eval_condition(device, {**cond, "op": "contains"})
    if op == "gt":
        try: return float(actual) > float(expected)
        except: return False
    if op == "gte":
        try: return float(actual) >= float(expected)
        except: return False
    if op == "lt":
        try: return float(actual) < float(expected)
        except: return False
    if op == "lte":
        try: return float(actual) <= float(expected)
        except: return False
    if op == "matches":
        if actual is None: return False
        try: return bool(re.search(str(expected), str(actual), re.IGNORECASE))
        except: return False
    if op == "length_gt":
        try: return len(actual) > int(expected)
        except: return False
    if op == "length_gte":
        try: return len(actual) >= int(expected)
        except: return False
    return False

class ThreatRuleEngine:
    """
    Logic engine for evaluates threat-detection rules.
    
    Manages a collection of built-in and external JSON rules, determining
    which security alerts apply to a given USB device based on its attributes.
    """
    def __init__(self) -> None:
        self._rules: List[Dict[str, Any]] = []
        self._lock  = threading.RLock()
        for rule in _BUILTIN_RULES:
            self._rules.append({**rule, "_source": "builtin"})

    def add_rule(self, rule: Dict[str, Any], source: str = "runtime") -> None:
        with self._lock:
            if not rule.get("rule_name") or not rule.get("conditions"):
                return
            self._rules.append({**rule, "_source": source})

    def load_rules_dir(self, directory: str) -> int:
        loaded = 0
        if not os.path.isdir(directory):
            return 0
        for fname in sorted(os.listdir(directory)):
            if not fname.endswith(".json"): continue
            fpath = os.path.join(directory, fname)
            try:
                with open(fpath, encoding="utf-8") as fh:
                    data = json.load(fh)
                rules = data if isinstance(data, list) else [data]
                for r in rules:
                    if not isinstance(r, dict): continue
                    if r.get("enabled", True):
                        self.add_rule(r, source=fpath)
                        loaded += 1
            except Exception as exc:
                log.warning("Failed to load rule file %s: %s", fpath, exc)
        return loaded

    def process(self, device: USBDevice) -> None:
        """Run all forensic threat rules against target device."""
        # Populate preliminary heuristic risk_level if unset so risk-based rules can evaluate
        if device.risk_level is None:
            from ..core.risk import RiskEngine
            device.risk_level = RiskEngine.assess_risk(device)

        matches: List[RuleMatch] = []
        with self._lock:
            rules_snapshot = list(self._rules)

        for rule in rules_snapshot:
            try:
                if not rule.get("enabled", True): continue
                conditions  = rule.get("conditions", [])
                match_mode  = rule.get("match", "all").lower()
                if not conditions: continue

                results = []
                for cond in conditions:
                    hit = _eval_condition(device, cond)
                    results.append((hit, cond))

                if match_mode == "any":
                    fired = any(h for h, _ in results)
                else:
                    fired = all(h for h, _ in results)

                if not fired: continue

                matched_summaries = []
                for hit, cond in results:
                    if hit:
                        field = cond.get("field", "?")
                        op    = cond.get("op", "?")
                        val   = cond.get("value", "")
                        matched_summaries.append(
                            f"{field} {op} {val}".strip() if val != "" else f"{field} {op}"
                        )

                matches.append(RuleMatch(
                    rule_name           = rule.get("rule_name",   "Unnamed Rule"),
                    description         = rule.get("description", ""),
                    severity            = rule.get("severity",    "Medium"),
                    tags                = rule.get("tags",        []),
                    matched_conditions  = matched_summaries,
                ))
            except Exception as e:
                log.error("Rule evaluation engine failure on %s: %s", device.serial_number, e)

        matches.sort(key=lambda m: _SEVERITY_ORDER.get(m.severity, 99))
        device.rule_matches = matches
