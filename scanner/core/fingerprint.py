"""
AegisUSB Core: Device Fingerprinting Service.

Provides stable hashing and complex fingerprinting algorithms to uniquely
identify USB hardware across different scan sessions.
"""
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from .device import USBDevice


def _dt_utc_iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


class FingerprintService:
    """
    Service for generating unique device identities and canonical evidence hashes.

    Uses cryptographic hashing of hardware attributes and forensic findings to create
    persistent identifiers and tamper-evident evidence digests.
    """

    @staticmethod
    def calculate_hash(device: USBDevice) -> str:
        """Calculate a stable identity hash for this device."""
        device_str = f"{device.vendor_id}:{device.product_id}:{device.serial_number}"
        return hashlib.sha256(device_str.encode()).hexdigest()

    @staticmethod
    def calculate_fingerprint(device: USBDevice) -> str:
        """Calculate a richer device fingerprint."""
        fp_str = (
            f"{device.vendor_id}:{device.product_id}:{device.serial_number}:"
            f"{device.friendly_name}:{device.vendor_name or ''}:{device.product_description or ''}"
        )
        return hashlib.sha256(fp_str.encode()).hexdigest()

    @staticmethod
    def calculate_evidence_hash(device: USBDevice) -> str:
        """
        Calculate a canonical SHA-256 digest over the device's forensic identity,
        UTC timestamps, alerts, matched rules, and hashed file artifacts.
        """
        files_summary = sorted(
            (
                {
                    "path": str(f.get("path", "")),
                    "sha256": str(f.get("sha256", "")),
                    "size_bytes": int(f.get("size_bytes", 0) or 0),
                    "suspicious": bool(f.get("suspicious", False)),
                }
                for f in (device.file_forensics or [])
            ),
            key=lambda x: (x["path"], x["sha256"]),
        )
        rules_summary = sorted(
            (
                {
                    "rule_name": str(getattr(m, "rule_name", "")),
                    "severity": str(getattr(m, "severity", "")),
                }
                for m in (device.rule_matches or [])
            ),
            key=lambda x: (x["severity"], x["rule_name"]),
        )
        payload: Dict[str, Any] = {
            "case_id": device.case_id or "",
            "vendor_id": (device.vendor_id or "").lower(),
            "product_id": (device.product_id or "").lower(),
            "serial_number": device.serial_number or "",
            "friendly_name": device.friendly_name or "",
            "vendor_name": device.vendor_name or "",
            "device_class": device.device_class or "",
            "device_type": device.device_type or "",
            "drive_letter": device.drive_letter or "",
            "is_bootable": device.is_bootable,
            "first_connect_utc": _dt_utc_iso(device.first_connect),
            "last_connect_utc": _dt_utc_iso(device.last_connect),
            "last_removed_utc": _dt_utc_iso(device.last_removed),
            "risk_level": device.risk_level or "Low",
            "anomaly_alerts": sorted(str(a) for a in (device.anomaly_alerts or [])),
            "spoof_alerts": sorted(str(a) for a in (device.spoof_alerts or [])),
            "network_exfil": sorted(str(a) for a in (device.network_exfil or [])),
            "payload_alerts": sorted(str(a.get("file") or a.get("name") or a) for a in (device.payload_alerts or [])),
            "process_alerts": sorted(f"{p.get('pid')}:{p.get('name')}" for p in (device.process_alerts or [])),
            "memory_alerts": sorted(str(m.get("message") or m.get("type", "")) for m in (device.memory_alerts or [])),
            "network_alerts": sorted(str(n.get("message") or n.get("type", "")) for n in (device.network_alerts or [])),
            "rules": rules_summary,
            "files": files_summary,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
