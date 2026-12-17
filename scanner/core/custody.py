"""
AegisUSB Core: Chain-of-Custody, Case Isolation, and Integrity Verification.

Provides deterministic UTC timestamps, unique Case IDs, SHA-256 artifact
manifest generation, and non-destructive read-only volume verification.
"""
import ctypes
import getpass
import hashlib
import json
import logging
import os
import platform
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .device import USBDevice

log = logging.getLogger("scanner")

TOOL_VERSION = "2.1.0"
_FILE_READ_ONLY_VOLUME = 0x00080000


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


def generate_case_id() -> str:
    """Generate a unique forensic Case ID in UTC."""
    stamp = utc_now().strftime("%Y%m%d-%H%M%S")
    suffix = uuid.uuid4().hex[:6].upper()
    return f"AEGIS-{stamp}-{suffix}"


def default_examiner() -> str:
    """Best-effort current OS user for Chain-of-Custody attribution."""
    try:
        return getpass.getuser() or "Unknown"
    except Exception:
        return "Unknown"


def sha256_file(path: str) -> Optional[str]:
    """Compute SHA-256 digest of a file on disk without loading it into memory."""
    if not path or not os.path.isfile(path):
        return None
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError as e:
        log.debug("SHA-256 failed for %s: %s", path, e)
        return None


def is_volume_read_only(mount_path: str) -> Optional[bool]:
    """
    Determine whether a mounted volume is read-only without writing to it.
    Returns True (read-only), False (read-write), or None (unknown/unavailable).
    """
    if not mount_path:
        return None
    s = mount_path.strip()
    if platform.system() == "Windows" and len(s) >= 2 and s[1] == ":" and s[0].isalpha():
        root = s.rstrip("\\/") + "\\"
        if not os.path.exists(root):
            return None
        try:
            fs_flags = ctypes.c_uint32(0)
            ok = ctypes.windll.kernel32.GetVolumeInformationW(
                ctypes.c_wchar_p(root),
                None,
                0,
                None,
                None,
                ctypes.byref(fs_flags),
                None,
                0,
            )
            if ok:
                return bool(fs_flags.value & _FILE_READ_ONLY_VOLUME)
        except Exception as e:
            log.debug("GetVolumeInformationW failed for %s: %s", root, e)
        return None

    # POSIX check via statvfs ST_RDONLY or /proc/mounts
    if not os.path.exists(s):
        return None
    try:
        if hasattr(os, "statvfs") and hasattr(os, "ST_RDONLY"):
            st = os.statvfs(s)
            return bool(st.f_flag & os.ST_RDONLY)
    except OSError:
        pass

    if os.path.exists("/proc/mounts"):
        try:
            target = os.path.realpath(s)
            best_mp = ""
            best_ro: Optional[bool] = None
            with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4:
                        mp = parts[1].replace("\\040", " ")
                        opts = parts[3].split(",")
                        if (target == mp or target.startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best_mp):
                            best_mp = mp
                            best_ro = "ro" in opts
            return best_ro
        except OSError:
            pass
    return None


def check_read_only_volumes(devices: List[USBDevice]) -> List[str]:
    """Check all mounted USB device paths and warn if any are mounted read-write."""
    warnings: List[str] = []
    seen_roots = set()
    for d in devices:
        if not d.drive_letter:
            continue
        for dl in d.drive_letter.split(","):
            entry = dl.strip()
            if not entry or entry in seen_roots:
                continue
            seen_roots.add(entry)
            ro = is_volume_read_only(entry)
            if ro is False:
                warnings.append(
                    f"WRITE_RISK: Volume '{entry}' ({d.friendly_name} / {d.serial_number}) "
                    "is mounted read-write; consider using a write-blocker or read-only mount."
                )
            elif ro is None:
                warnings.append(
                    f"READ_ONLY_UNKNOWN: Could not verify write-protection status for '{entry}'."
                )
    return warnings


class ChainOfCustodyManifest:
    """
    Maintains a tamper-evident SHA-256 manifest for a forensic scan session.
    """

    def __init__(
        self,
        case_id: Optional[str] = None,
        examiner: Optional[str] = None,
        case_dir: Optional[str] = None,
        read_only_checked: bool = False,
    ):
        self.case_id = case_id or generate_case_id()
        self.examiner = examiner or default_examiner()
        self.case_dir = os.path.abspath(case_dir) if case_dir else None
        self.hostname = platform.node()
        self.os_info = f"{platform.system()} {platform.release()} ({platform.machine()})"
        self.tool_version = TOOL_VERSION
        self.scan_started_utc = utc_now_iso()
        self.scan_ended_utc: Optional[str] = None
        self.read_only_checked = read_only_checked
        self.collection_warnings: List[str] = []
        self.artifacts: List[Dict[str, Any]] = []
        self.devices: List[Dict[str, Any]] = []

    def add_warning(self, warning: str) -> None:
        if warning and warning not in self.collection_warnings:
            self.collection_warnings.append(warning)

    def set_devices(self, devices: List[USBDevice]) -> None:
        self.scan_ended_utc = utc_now_iso()
        self.devices = [
            {
                "serial_number": d.serial_number,
                "vendor_id": d.vendor_id,
                "product_id": d.product_id,
                "friendly_name": d.friendly_name,
                "risk_level": d.risk_level,
                "evidence_hash": d.evidence_hash,
                "case_id": d.case_id or self.case_id,
            }
            for d in devices
        ]

    def add_artifact(self, kind: str, path: str) -> Optional[Dict[str, Any]]:
        if not path or not os.path.isfile(path):
            return None
        abs_path = os.path.abspath(path)
        digest = sha256_file(abs_path)
        entry = {
            "kind": kind,
            "path": abs_path,
            "filename": os.path.basename(abs_path),
            "size_bytes": os.path.getsize(abs_path),
            "sha256": digest,
            "recorded_utc": utc_now_iso(),
        }
        # Replace any prior record for the exact same output path
        self.artifacts = [a for a in self.artifacts if a.get("path") != abs_path]
        self.artifacts.append(entry)
        return entry

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "examiner": self.examiner,
            "hostname": self.hostname,
            "os_info": self.os_info,
            "tool_version": self.tool_version,
            "case_dir": self.case_dir,
            "scan_started_utc": self.scan_started_utc,
            "scan_ended_utc": self.scan_ended_utc or utc_now_iso(),
            "read_only_checked": self.read_only_checked,
            "collection_warnings": list(self.collection_warnings),
            "device_count": len(self.devices),
            "devices": list(self.devices),
            "artifacts": list(self.artifacts),
        }

    def write(self, output_path: str) -> str:
        abs_out = os.path.abspath(output_path)
        parent = os.path.dirname(abs_out)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(abs_out, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)
        return abs_out
