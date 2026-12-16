"""
AegisUSB Engines: Process Temporal Correlation.

Analyzes the OS process list to identify processes spawned immediately 
following a USB device connection, focusing on high-risk interpreters and
processes accessing the USB filesystem.
"""
import os
import psutil
import logging
from datetime import datetime
from typing import List, Dict
from ..core.device import USBDevice

log = logging.getLogger("scanner")

class ProcessCorrelator:
    """
    Forensic engine for process-to-hardware correlation.
    
    Identifies potentially malicious software activity triggered by USB
    hardware events by monitoring the execution timeline and file access
    patterns.
    """
    HIGH_RISK_PROCS = {
        "powershell", "powershell.exe", "cmd", "cmd.exe",
        "wscript", "cscript", "mshta", "rundll32",
        "nc", "netcat", "python", "python3",
        "curl", "wget", "certutil",
    }
    CORRELATE_WINDOW_S = 60

    def process(self, device: USBDevice) -> None:
        """Correlate active processes with USB plug-events."""
        if not device.last_connect:
            return

        connect_ts = device.last_connect.timestamp()
        near_boot = False
        try:
            boot_ts = psutil.boot_time()
            near_boot = 0 <= (connect_ts - boot_ts) <= 90
        except Exception:
            pass

        drives = []
        if device.drive_letter:
            for d in device.drive_letter.split(","):
                s = d.strip()
                if not s:
                    continue
                if os.name == "nt" or (len(s) >= 2 and s[1] == ":"):
                    drives.append(s.rstrip("\\/").upper())
                else:
                    drives.append(s.rstrip("/") or "/")

        def _matches_drive(path_str: str) -> bool:
            if not path_str or not drives:
                return False
            if os.name == "nt":
                up = path_str.upper()
                return any(up.startswith(dr) for dr in drives)
            return any(path_str == dr or path_str.startswith(dr.rstrip("/") + "/") for dr in drives)

        try:
            for proc in psutil.process_iter(["pid", "name", "exe", "create_time", "cmdline"]):
                try:
                    info = proc.info
                    name_lo = (info.get("name") or "").lower()
                    exe_path = info.get("exe") or ""
                    create_ts = info.get("create_time", 0)
                    delta = create_ts - connect_ts

                    # Only look at processes started within the correlation window
                    if not (0 <= delta <= self.CORRELATE_WINDOW_S):
                        continue

                    is_risky = name_lo in self.HIGH_RISK_PROCS
                    launched_from_usb = _matches_drive(exe_path)
                    open_on_usb = []

                    if drives and (is_risky or launched_from_usb):
                        try:
                            for of in proc.open_files():
                                if _matches_drive(of.path):
                                    open_on_usb.append(of.path)
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass

                    # At Windows boot, internal USB devices enumerate alongside startup shells;
                    # suppress generic process-name alerts unless tied to the USB drive itself.
                    if near_boot and not (launched_from_usb or open_on_usb):
                        continue

                    if is_risky or launched_from_usb or open_on_usb:
                        device.process_alerts.append({
                            "pid": info["pid"],
                            "name": info.get("name"),
                            "exe": info.get("exe"),
                            "started_s_after_connect": round(delta, 1),
                            "high_risk": is_risky or launched_from_usb,
                            "cmdline": " ".join(info.get("cmdline") or [])[:200],
                            "open_on_usb": open_on_usb,
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as e:
                    log.debug("Process churn during correlation: %s", e)
        except Exception as e:
            log.error("Process Correlation failure: %s", e)
