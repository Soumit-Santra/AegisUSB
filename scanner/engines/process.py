"""
AegisUSB Engines: Process Temporal Correlation.

Analyzes the OS process list to identify processes spawned immediately 
following a USB device connection, focusing on high-risk interpreters and
processes accessing the USB filesystem.
"""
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
        """ Correlate active processes with USB plug-events."""
        if not device.last_connect:
            return

        connect_ts = device.last_connect.timestamp()
        drive = None
        if device.drive_letter:
            drive = device.drive_letter.split(",")[0].strip().rstrip("\\").upper()

        try:
            for proc in psutil.process_iter(["pid", "name", "exe", "create_time", "cmdline"]):
                try:
                    info = proc.info
                    name_lo = (info.get("name") or "").lower()
                    create_ts = info.get("create_time", 0)
                    delta = create_ts - connect_ts

                    # Only look at processes started within the correlation window
                    if not (0 <= delta <= self.CORRELATE_WINDOW_S):
                        continue

                    is_risky = name_lo in self.HIGH_RISK_PROCS
                    open_on_usb = []

                    if drive and is_risky:
                        try:
                            for of in proc.open_files():
                                if of.path.upper().startswith(drive):
                                    open_on_usb.append(of.path)
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass

                    if is_risky or open_on_usb:
                        device.process_alerts.append({
                            "pid":                    info["pid"],
                            "name":                   info.get("name"),
                            "started_s_after_connect": round(delta, 1),
                            "high_risk":              is_risky,
                            "cmdline":                " ".join(info.get("cmdline") or [])[:200],
                            "open_on_usb":            open_on_usb,
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as e:
                    log.debug("Process churn during correlation: %s", e)
        except Exception as e:
            log.error("Process Correlation failure: %s", e)
