"""
AegisUSB Engines: Payload and Malware Detection.

Scans USB storage and serial interfaces for malicious payloads using a 
combination of file extension analysis, magic signature matching, and 
suspicious string heuristics.
"""
import os
import logging
from typing import List, Dict, Tuple
from ..core.device import USBDevice

log = logging.getLogger("scanner")

class PayloadDetector:
    """
    Static analysis engine for identifying malicious payloads.
    
    Inspects hardware interfaces and storage filesystems for known indicators
    of malicious software, automated infection markers, and IoT-based payloads.
    """
    PAYLOAD_EXTENSIONS = {
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js",
        ".jar", ".py", ".sh", ".elf", ".scr", ".pif", ".com", ".hta",
        ".wsf", ".lnk",
    }
    MAGIC_SIGNATURES: List[Tuple[bytes, str]] = [
        (b"MZ",             "PE executable (MZ header)"),
        (b"\x7fELF",        "ELF binary"),
        (b"PK\x03\x04",    "ZIP/JAR archive"),
        (b"#!",             "Shell script (shebang)"),
        (b"powershell",     "PowerShell script content"),
        (b"cmd.exe",        "CMD reference"),
        (b"[AutoRun]",      "AutoRun infection marker"),
    ]
    SUSPICIOUS_STRINGS = [
        b"DownloadString", b"IEX", b"Invoke-Expression",
        b"base64", b"bypass", b"EncodedCommand",
        b"WScript.Shell", b"CreateObject",
        b"nc.exe", b"netcat", b"mimikatz",
    ]

    def process(self, device: USBDevice) -> None:
        """ Seek and identify malicious hardware payloads."""
        # Non-storage devices (HID, Bluetooth, Network adapters) have no filesystem.
        # Attempting to scan them produces meaningless 'Invalid root path' noise.
        # Only scan Mass Storage OR devices with an explicit drive letter.
        has_storage = device.device_class == "Mass Storage" or bool(device.drive_letter)
        if not has_storage:
            return

        try:
            device.payload_alerts.extend(self._scan_storage_payloads(device))

            serial_info = self._get_serial_port_info(device)
            if serial_info:
                device.payload_alerts.append({
                    "type": "SERIAL_PORT",
                    "reason": f"Active Serial/IoT interface found: {serial_info['port']}",
                    "details": serial_info
                })
        except Exception as e:
            log.error("Payload Process Failure on %s: %s", device.serial_number, e)

    def _scan_storage_payloads(self, device: USBDevice) -> List[Dict]:
        root = None
        if device.drive_letter:
            root = device.drive_letter.split(",")[0].strip().rstrip("\\") + "\\"
        elif device.device_path and not device.device_path.startswith("/dev"):
            root = device.device_path
        if not root or not os.path.exists(root):
            log.debug("Payload Detector: No accessible filesystem for device %s (not mounted or ejected)", device.serial_number)
            return []

        alerts: List[Dict] = []
        for dirpath, _, files in os.walk(root):
            for fname in files:
                fpath, ext = os.path.join(dirpath, fname), os.path.splitext(fname)[1].lower()
                hits = []
                if ext in self.PAYLOAD_EXTENSIONS: hits.append(f"suspicious extension: {ext}")
                if fname.lower() == "autorun.inf": hits.append("autorun.inf present")
                try:
                    with open(fpath, "rb") as fh: header = fh.read(4096).lower()
                    for magic, label in self.MAGIC_SIGNATURES:
                        if magic.lower() in header: hits.append(label)
                    for sus in self.SUSPICIOUS_STRINGS:
                        if sus.lower() in header: hits.append(f"suspicious string: {sus.decode(errors='replace')}")
                except Exception as e:
                    log.debug("Payload Detector: Failed to scan %s: %s", fpath, e)
                if hits: alerts.append({"file": fpath, "name": fname, "reason": hits})
        return alerts

    def _get_serial_port_info(self, device: USBDevice):
        """Deep forensic inspection for hidden Serial/IoT payloads."""
        try:
            import serial.tools.list_ports
            for port in serial.tools.list_ports.comports():
                if port.vid and port.pid:
                    if f"{port.vid:04x}" == device.vendor_id and f"{port.pid:04x}" == device.product_id:
                        return {"port": port.device, "description": port.description, "hwid": port.hwid}
        except Exception as e:
            log.debug("Payload Detector: Serial port inspection failure (pyserial may not be installed): %s", e)
        return None
