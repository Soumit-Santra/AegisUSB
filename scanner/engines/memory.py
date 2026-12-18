"""
AegisUSB Engines: Memory Forensics.

Performs deep memory inspection of processes correlated with USB events to 
detect reflective injection, shellcode, and suspicious module loads.
"""
import ctypes
import logging
import platform
import psutil
from typing import List, Dict
from ..core.device import USBDevice

log = logging.getLogger("scanner")

# Windows VirtualQueryEx constants for detecting unbacked executable private memory
_PROCESS_QUERY_INFORMATION = 0x0400
_PROCESS_VM_READ = 0x0010
_MEM_COMMIT = 0x1000
_MEM_PRIVATE = 0x20000
_PAGE_EXEC_FLAGS = {0x10, 0x20, 0x40, 0x80}  # EXECUTE, EXECUTE_READ, EXECUTE_READWRITE, EXECUTE_WRITECOPY


class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32),
        ("PartitionId", ctypes.c_uint16),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
    ]


class MemoryForensicsEngine:
    """
    Advanced Memory Forensics Engine.

    Inspects process memory maps for indicators of compromise (IoC) such as
    orphaned executable regions (reflective injection) and modules loaded
    from unauthorized directories.
    """

    def process(self, device: USBDevice) -> None:
        """In-depth memory inspection for correlated processes."""
        if not device.process_alerts:
            return

        seen_pids = set()
        for alert in device.process_alerts:
            pid = alert.get("pid")
            if not pid or pid in seen_pids:
                continue
            seen_pids.add(pid)

            findings = self._scan_process_memory(pid)
            if findings:
                device.memory_alerts.extend(findings)

    def _scan_process_memory(self, pid: int) -> List[Dict]:
        findings: List[Dict] = []
        try:
            proc = psutil.Process(pid)

            # 1. Module path inspection via psutil memory_maps (Linux/Windows; unsupported on macOS)
            if hasattr(proc, "memory_maps"):
                try:
                    maps = proc.memory_maps(grouped=False)
                    for m in maps:
                        perms = getattr(m, "perms", "") or ""
                        mpath = getattr(m, "path", "") or ""
                        if "x" in perms and not mpath.strip():
                            findings.append({
                                "type": "REFLECTIVE_INJECTION",
                                "severity": "Critical",
                                "pid": pid,
                                "address": m.addr,
                                "message": f"PID {pid}: Orphaned executable memory segment at {m.addr} (No backing file).",
                                "details": f"Memory region at {m.addr} has '{perms}' with no file on disk.",
                            })
                        elif mpath and self._is_suspicious_path(mpath):
                            findings.append({
                                "type": "SENSITIVE_MODULE_LOAD",
                                "severity": "High",
                                "pid": pid,
                                "path": mpath,
                                "message": f"PID {pid}: Executable module loaded from high-risk directory: {mpath}",
                                "details": f"Process loaded code from: {mpath}",
                            })
                except (psutil.AccessDenied, psutil.NoSuchProcess, NotImplementedError, AttributeError):
                    pass

            # 2. Windows VirtualQueryEx scan for unbacked private executable memory
            if platform.system() == "Windows":
                findings.extend(self._scan_windows_private_exec(pid))

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        return findings

    def _scan_windows_private_exec(self, pid: int, max_findings: int = 10) -> List[Dict]:
        """Use VirtualQueryEx on Windows to spot MEM_PRIVATE + PAGE_EXECUTE* regions."""
        findings: List[Dict] = []
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ, False, pid)
        if not handle:
            return findings

        try:
            mbi = _MEMORY_BASIC_INFORMATION()
            mbi_size = ctypes.sizeof(mbi)
            addr = 0
            max_addr = 0x7FFFFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x7FFFFFFF

            kernel32.VirtualQueryEx.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(_MEMORY_BASIC_INFORMATION),
                ctypes.c_size_t,
            ]
            kernel32.VirtualQueryEx.restype = ctypes.c_size_t

            while addr < max_addr and len(findings) < max_findings:
                ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_size)
                if ret == 0:
                    break
                protect_base = mbi.Protect & 0xFF
                if (
                    mbi.State == _MEM_COMMIT
                    and mbi.Type == _MEM_PRIVATE
                    and protect_base in _PAGE_EXEC_FLAGS
                ):
                    findings.append({
                        "type": "REFLECTIVE_INJECTION",
                        "severity": "Critical",
                        "pid": pid,
                        "address": hex(mbi.BaseAddress or addr),
                        "message": (
                            f"PID {pid}: Unbacked private executable memory at "
                            f"{hex(mbi.BaseAddress or addr)} (protect=0x{mbi.Protect:x})."
                        ),
                        "details": f"MEM_PRIVATE executable region of size {mbi.RegionSize} bytes.",
                    })
                step = mbi.RegionSize or 4096
                addr += step
        except Exception as e:
            log.debug("VirtualQueryEx scan failed for PID %s: %s", pid, e)
        finally:
            kernel32.CloseHandle(handle)
        return findings

    def _is_suspicious_path(self, path: str) -> bool:
        """Checks if a module path is in a high-risk directory (Windows, Linux, macOS)."""
        low_path = path.lower().replace("/", "\\")
        risk_dirs = [
            "\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\",
            "\\tmp\\", "\\dev\\shm\\", "\\var\\tmp\\", "\\private\\tmp\\", "\\users\\shared\\",
        ]
        return any(d in low_path for d in risk_dirs)
