"""
AegisUSB Engines: Payload and Malware Detection.

Scans USB storage and serial interfaces for malicious payloads using a 
combination of file extension analysis, magic signature matching, and 
suspicious string heuristics.
"""
import os
import re
import logging
import zipfile
from typing import List, Dict, Tuple
from ..core.device import USBDevice
from .deep_inspect import inspect_iso_container, inspect_office_macros

log = logging.getLogger("scanner")


class PayloadDetector:
    """
    Static analysis engine for identifying malicious payloads.

    Inspects hardware interfaces and storage filesystems for known indicators
    of malicious software, automated infection markers, weaponized shortcuts,
    dangerous archive members, and IoT-based payloads.
    """
    PAYLOAD_EXTENSIONS = {
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jar",
        ".py", ".sh", ".elf", ".scr", ".pif", ".com", ".hta", ".wsf", ".lnk",
    }
    ARCHIVE_EXTENSIONS = {".zip", ".jar"}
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
        b"mshta", b"rundll32", b"certutil",
    ]
    _LNK_SUSPICIOUS_RE = re.compile(
        r"(powershell|cmd\.exe|mshta|wscript|cscript|rundll32|certutil|bitsadmin|http://|https://|-enc\b|-encodedcommand)",
        re.IGNORECASE,
    )

    def process(self, device: USBDevice) -> None:
        """Seek and identify malicious hardware payloads."""
        has_storage = (
            device.device_class == "Mass Storage"
            or device.device_type == "Storage"
            or bool(device.drive_letter)
        )

        try:
            if has_storage:
                device.payload_alerts.extend(self._scan_storage_payloads(device))

            # Inspect USB serial/COM interfaces even for non-storage / microcontroller devices
            if has_storage or device.device_type == "Microcontroller" or device.device_class in ("USB Device", "USB Composite"):
                serial_info = self._get_serial_port_info(device)
                if serial_info:
                    device.payload_alerts.append({
                        "type": "SERIAL_PORT",
                        "name": serial_info["port"],
                        "reason": [f"Active Serial/IoT interface found: {serial_info['port']}"],
                        "details": serial_info,
                    })
        except Exception as e:
            log.error("Payload Process Failure on %s: %s", device.serial_number, e)

    @staticmethod
    def _decode_bilingual(data: bytes) -> str:
        """Decode both ASCII/UTF-8 and UTF-16LE fragments for wide-string matching."""
        ascii_txt = data.decode("latin-1", errors="ignore")
        utf16_txt = data.decode("utf-16le", errors="ignore")
        return f"{ascii_txt}\n{utf16_txt}".lower()

    def _inspect_lnk(self, fpath: str, data: bytes) -> List[str]:
        """Extract suspicious target/argument markers from Windows .lnk shortcuts."""
        hits: List[str] = []
        try:
            if len(data) >= 4 and data[:4] == b"\x4c\x00\x00\x00":
                # Read up to 64 KB if file is larger than initial 4 KB header
                full_data = data
                if os.path.getsize(fpath) <= 262144:
                    with open(fpath, "rb") as fh:
                        full_data = fh.read(262144)
                decoded = self._decode_bilingual(full_data)
                for m in self._LNK_SUSPICIOUS_RE.findall(decoded):
                    tag = f"LNK target indicator: {m.lower()}"
                    if tag not in hits:
                        hits.append(tag)
        except Exception as e:
            log.debug("LNK inspection error on %s: %s", fpath, e)
        return hits

    def _inspect_zip(self, fpath: str) -> List[str]:
        """Inspect ZIP/JAR archive entries without extracting to disk."""
        hits: List[str] = []
        try:
            if os.path.getsize(fpath) > 50 * 1024 * 1024:
                return hits
            with zipfile.ZipFile(fpath, "r") as zf:
                for info in zf.infolist()[:200]:
                    ext = os.path.splitext(info.filename)[1].lower()
                    if ext in self.PAYLOAD_EXTENSIONS:
                        hits.append(f"Archive contains {ext}: {info.filename}")
                        if len(hits) >= 5:
                            break
        except Exception as e:
            log.debug("Archive inspection skipped on %s: %s", fpath, e)
        return hits

    @staticmethod
    def _normalize_mount_root(entry: str) -> str:
        s = entry.strip()
        # Windows drive letter like 'E:' or 'E:\'
        if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
            return s.rstrip("\\/") + "\\"
        # POSIX mount path like '/media/user/USB'
        return s

    def _scan_storage_payloads(self, device: USBDevice) -> List[Dict]:
        roots: List[str] = []
        if device.drive_letter:
            roots = [
                self._normalize_mount_root(dl)
                for dl in device.drive_letter.split(",")
                if dl.strip()
            ]
        elif device.device_path and not device.device_path.startswith(("/dev", "/sys")):
            roots = [device.device_path]

        roots = [r for r in roots if os.path.exists(r)]
        if not roots:
            log.debug("Payload Detector: No accessible filesystem for device %s (not mounted or ejected)", device.serial_number)
            return []

        alerts: List[Dict] = []
        scanned = 0
        for root in roots:
            for dirpath, _, files in os.walk(root):
                for fname in files:
                    scanned += 1
                    if scanned > 2000:
                        return alerts
                    fpath = os.path.join(dirpath, fname)
                    ext = os.path.splitext(fname)[1].lower()
                    hits: List[str] = []
                    if ext in self.PAYLOAD_EXTENSIONS:
                        hits.append(f"suspicious extension: {ext}")
                    if fname.lower() == "autorun.inf":
                        hits.append("autorun.inf present")
                    try:
                        with open(fpath, "rb") as fh:
                            raw = fh.read(4096)
                        header_lo = raw.lower()
                        wide_lo = self._decode_bilingual(raw)

                        for magic, label in self.MAGIC_SIGNATURES:
                            if magic.lower() in header_lo or magic.decode("latin-1").lower() in wide_lo:
                                hits.append(label)
                        for sus in self.SUSPICIOUS_STRINGS:
                            sus_txt = sus.decode(errors="replace")
                            if sus.lower() in header_lo or sus_txt.lower() in wide_lo:
                                hits.append(f"suspicious string: {sus_txt}")

                        if ext == ".lnk":
                            hits.extend(self._inspect_lnk(fpath, raw))
                        elif ext in self.ARCHIVE_EXTENSIONS:
                            hits.extend(self._inspect_zip(fpath))
                        elif ext in {".docm", ".xlsm", ".pptm", ".dotm", ".doc", ".xls", ".ppt"}:
                            hits.extend(inspect_office_macros(fpath))
                        elif ext in {".iso", ".img"}:
                            hits.extend(inspect_iso_container(fpath))
                    except Exception as e:
                        log.debug("Payload Detector: Failed to scan %s: %s", fpath, e)
                    if hits:
                        alerts.append({"file": fpath, "name": fname, "reason": hits})
        return alerts

    def _get_serial_port_info(self, device: USBDevice):
        """Deep forensic inspection for hidden Serial/IoT payloads."""
        try:
            import serial.tools.list_ports
            vid_lo = (device.vendor_id or "").lower()
            pid_lo = (device.product_id or "").lower()
            for port in serial.tools.list_ports.comports():
                if port.vid and port.pid:
                    if f"{port.vid:04x}" == vid_lo and f"{port.pid:04x}" == pid_lo:
                        return {"port": port.device, "description": port.description, "hwid": port.hwid}
        except Exception as e:
            log.debug("Payload Detector: Serial port inspection failure (pyserial may not be installed): %s", e)
        return None
