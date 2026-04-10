"""
AegisUSB Core: Device Fingerprinting Service.

Provides stable hashing and complex fingerprinting algorithms to uniquely
identify USB hardware across different scan sessions.
"""
import hashlib
from typing import Optional
from .device import USBDevice

class FingerprintService:
    """
    Service for generating unique device identities.
    
    Uses cryptographic hashing of hardware attributes to create persistent
    identifiers for tracking devices across historic forensics and live monitoring.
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
