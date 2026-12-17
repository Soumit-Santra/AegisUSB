"""
AegisUSB Engines: Deep Binary, Macro, and Container Inspection.

Provides cross-platform inspection (with optional library acceleration and
pure-Python fallbacks) for:
  - PE executables/DLLs (imphash, compile time, suspicious imports, Authenticode)
  - Office macro-enabled documents (.docm, .xlsm, .pptm, .doc, .xls)
  - ISO / IMG disk containers (.iso, .img)
"""
import ctypes
import logging
import os
import struct
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger("scanner")

SUSPICIOUS_PE_IMPORTS = {
    "virtualalloc", "virtualallocex", "writeprocessmemory", "createremotethread",
    "ntcreatethreadex", "loadlibrarya", "loadlibraryw", "getprocaddress",
    "winexec", "shellexecutea", "shellexecutew", "urldownloadtofilea",
    "urldownloadtofilew", "isdebuggerpresent", "setwindowshookexa",
}

DANGEROUS_INNER_EXTS = {
    ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jar",
    ".py", ".sh", ".elf", ".scr", ".pif", ".com", ".hta", ".wsf", ".lnk",
}

_MACRO_INDICATORS = (
    b"autoopen", b"auto_open", b"document_open", b"workbook_open",
    b"wscript.shell", b"createobject", b"powershell", b"shell(",
)


def _verify_authenticode_windows(fpath: str) -> Optional[str]:
    """Verify Authenticode signature on Windows via WinVerifyTrust."""
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes

        class _GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class _WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE),
                ("pgKnownSubject", ctypes.c_void_p),
            ]

        class _WINTRUST_DATA(ctypes.Structure):
            _fields_ = [
                ("cbStruct", wintypes.DWORD),
                ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p),
                ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD),
                ("dwUnionChoice", wintypes.DWORD),
                ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
                ("dwStateAction", wintypes.DWORD),
                ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPCWSTR),
                ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD),
                ("pSignatureSettings", ctypes.c_void_p),
            ]

        # WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        action_guid = _GUID(
            0x00AAC56B,
            0xCD44,
            0x11D0,
            (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
        )
        file_info = _WINTRUST_FILE_INFO(ctypes.sizeof(_WINTRUST_FILE_INFO), fpath, None, None)
        wt_data = _WINTRUST_DATA(
            cbStruct=ctypes.sizeof(_WINTRUST_DATA),
            dwUIChoice=2,           # WTD_UI_NONE
            fdwRevocationChecks=0,  # WTD_REVOKE_NONE
            dwUnionChoice=1,        # WTD_CHOICE_FILE
            pFile=ctypes.pointer(file_info),
            dwStateAction=0,        # WTD_STATEACTION_IGNORE
            dwProvFlags=0x00000010, # WTD_REVOCATION_CHECK_NONE
        )

        wintrust = ctypes.windll.wintrust
        wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.POINTER(_WINTRUST_DATA)]
        wintrust.WinVerifyTrust.restype = ctypes.c_long
        res = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wt_data))
        if res == 0:
            return "Signed/Valid"
        if res == -2146762496:
            return "Unsigned"
        return f"Invalid/Untrusted (0x{res & 0xFFFFFFFF:08X})"
    except Exception as e:
        log.debug("WinVerifyTrust skipped on %s: %s", fpath, e)
        return None


def analyze_pe_file(fpath: str) -> Optional[Dict[str, Any]]:
    """
    Inspect a PE binary (.exe/.dll/.scr) for compile timestamp, imphash,
    suspicious imports, and Authenticode signature status.
    """
    try:
        with open(fpath, "rb") as fh:
            head = fh.read(4096)
        if len(head) < 64 or head[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if e_lfanew + 24 > len(head):
            with open(fpath, "rb") as fh:
                fh.seek(e_lfanew)
                pe_hdr = fh.read(264)
        else:
            pe_hdr = head[e_lfanew:]
        if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
            return None

        ts_raw = struct.unpack_from("<I", pe_hdr, 8)[0]
        compile_utc = (
            datetime.fromtimestamp(ts_raw, tz=timezone.utc).isoformat()
            if ts_raw > 0 else None
        )
        magic = struct.unpack_from("<H", pe_hdr, 24)[0] if len(pe_hdr) >= 26 else 0
        sec_dir_off = 24 + (112 if magic == 0x20B else 96) + 32
        has_cert_table = False
        if len(pe_hdr) >= sec_dir_off + 8:
            _, sec_size = struct.unpack_from("<II", pe_hdr, sec_dir_off)
            has_cert_table = sec_size > 0
    except OSError:
        return None

    result: Dict[str, Any] = {
        "compile_time_utc": compile_utc,
        "has_cert_table": has_cert_table,
        "signature_status": _verify_authenticode_windows(fpath) or ("EmbeddedCert" if has_cert_table else "Unsigned"),
        "imphash": None,
        "suspicious_imports": [],
        "high_entropy_sections": [],
    }

    try:
        import pefile
        pe = pefile.PE(fpath, fast_load=False)
        try:
            result["imphash"] = pe.get_imphash()
        except Exception:
            pass
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        iname = imp.name.decode("latin-1", errors="ignore")
                        if iname.lower() in SUSPICIOUS_PE_IMPORTS and iname not in result["suspicious_imports"]:
                            result["suspicious_imports"].append(iname)
        for sec in getattr(pe, "sections", []):
            ent = sec.get_entropy()
            if ent > 7.2:
                sname = sec.Name.rstrip(b"\x00").decode("latin-1", errors="ignore")
                result["high_entropy_sections"].append(f"{sname}:{round(ent, 2)}")
        pe.close()
    except ImportError:
        pass
    except Exception as e:
        log.debug("pefile inspection error on %s: %s", fpath, e)

    return result


def inspect_office_macros(fpath: str) -> List[str]:
    """Detect VBA macros and suspicious auto-execution markers in Office files."""
    ext = os.path.splitext(fpath)[1].lower()
    if ext not in {".docm", ".xlsm", ".pptm", ".dotm", ".doc", ".xls", ".ppt"}:
        return []

    hits: List[str] = []
    try:
        from oletools.olevba import VBA_Parser
        vba = VBA_Parser(fpath)
        try:
            if vba.detect_vba_macros():
                hits.append("VBA macro present (oletools)")
                for kw_type, keyword, _desc in vba.analyze_macros():
                    if kw_type in ("AutoExec", "Suspicious"):
                        tag = f"Macro {kw_type}: {keyword}"
                        if tag not in hits:
                            hits.append(tag)
                            if len(hits) >= 6:
                                break
        finally:
            vba.close()
        return hits
    except ImportError:
        pass
    except Exception as e:
        log.debug("oletools inspection skipped on %s: %s", fpath, e)

    try:
        if zipfile.is_zipfile(fpath):
            with zipfile.ZipFile(fpath, "r") as zf:
                for name in zf.namelist():
                    if name.lower().endswith("vbaproject.bin"):
                        hits.append(f"VBA macro container present ({name})")
                        data = zf.read(name).lower()
                        for ind in _MACRO_INDICATORS:
                            if ind in data:
                                hits.append(f"Macro indicator: {ind.decode('latin-1')}")
        else:
            with open(fpath, "rb") as fh:
                blob = fh.read(2 * 1024 * 1024).lower()
            if b"vba" in blob and any(ind in blob for ind in _MACRO_INDICATORS):
                hits.append("Legacy Office VBA macro indicators detected")
    except Exception as e:
        log.debug("Macro fallback inspection error on %s: %s", fpath, e)
    return hits


def inspect_iso_container(fpath: str) -> List[str]:
    """Inspect .iso / .img disk containers for dangerous inner payloads."""
    ext = os.path.splitext(fpath)[1].lower()
    if ext not in {".iso", ".img"}:
        return []

    hits: List[str] = []
    try:
        import pycdlib
        iso = pycdlib.PyCdlib()
        iso.open(fpath)
        try:
            for dirname, _dirlist, filelist in iso.walk(iso_path="/"):
                for fname in filelist:
                    clean_name = fname.split(";")[0]
                    inner_ext = os.path.splitext(clean_name)[1].lower()
                    if inner_ext in DANGEROUS_INNER_EXTS:
                        hits.append(f"ISO contains {inner_ext}: {dirname.rstrip('/')}/{clean_name}")
                        if len(hits) >= 6:
                            return hits
        finally:
            iso.close()
        return hits
    except ImportError:
        pass
    except Exception as e:
        log.debug("pycdlib inspection failed on %s: %s", fpath, e)

    try:
        if os.path.getsize(fpath) > 100 * 1024 * 1024:
            return hits
        with open(fpath, "rb") as fh:
            blob = fh.read(4 * 1024 * 1024)
        text = f"{blob.decode('latin-1', errors='ignore')}\n{blob.decode('utf-16be', errors='ignore')}"
        low = text.lower()
        for dext in sorted(DANGEROUS_INNER_EXTS):
            if dext in low:
                hits.append(f"ISO container references {dext} payload")
                if len(hits) >= 5:
                    break
    except OSError:
        pass
    return hits
