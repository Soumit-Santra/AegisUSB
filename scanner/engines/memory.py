"""
AegisUSB Engines: Memory Forensics.

Performs deep memory inspection of processes correlated with USB events to 
detect reflective injection, shellcode, and suspicious module loads.
"""
import logging
import psutil
import os
from typing import List, Dict
from ..core.device import USBDevice

log = logging.getLogger("scanner")

class MemoryForensicsEngine:
    """
    Advanced Memory Forensics Engine.
    
    Inspects process memory maps for indicators of compromise (IoC) such as
    orphaned executable regions (reflective injection) and modules loaded
    from unauthorized directories.
    """

    def process(self, device: USBDevice) -> None:
        """
        In-depth memory inspection for correlated processes.
        """
        if not device.process_alerts:
            return

        for alert in device.process_alerts:
            pid = alert.get("pid")
            if not pid: continue
            
            findings = self._scan_process_memory(pid)
            if findings:
                if not hasattr(device, "memory_alerts"):
                    device.memory_alerts = []
                device.memory_alerts.extend(findings)

    def _scan_process_memory(self, pid: int) -> List[Dict]:
        findings = []
        try:
            proc = psutil.Process(pid)
            
            # 1. Reflective & Module Integrity Check
            # Logic: Iterate maps and find RX/RWX segments with no backing file
            try:
                maps = proc.memory_maps(grouped=False)
                for m in maps:
                    # Check for memory regions marked as executable
                    # Note: psutil's 'perms' string on Windows is simplified (r/w/x)
                    if 'x' in m.perms:
                        # If an executable region has no backing file path, it's a huge red flag
                        # This is a key indicator of Reflective DLL Injection or Shellcode injection
                        if not m.path or m.path.strip() == "":
                             findings.append({
                                "type": "REFLECTIVE_INJECTION",
                                "severity": "Critical",
                                "address": m.addr,
                                "message": f"Orphaned executable memory segment detected (No backing file).",
                                "details": f"Memory region at {m.addr} has '{m.perms}' but no associated file on disk."
                            })
                        # If it is backed by a file, is it in a "dangerous" location?
                        elif self._is_suspicious_path(m.path):
                             findings.append({
                                "type": "SENSITIVE_MODULE_LOAD",
                                "severity": "High",
                                "path": m.path,
                                "message": "Executable module loaded from high-risk directory.",
                                "details": f"Process loaded code from: {m.path}"
                            })

            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        return findings

    def _is_suspicious_path(self, path: str) -> bool:
        """Checks if a module path is in a high-risk directory like Temp or AppData."""
        low_path = path.lower()
        risk_dirs = ["\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\"]
        return any(d in low_path for d in risk_dirs)
