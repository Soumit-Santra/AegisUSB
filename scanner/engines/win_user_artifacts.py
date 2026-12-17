"""
AegisUSB Engines: Windows User Attribution & Post-Removal Forensic Artifacts.

Recovers user attribution and post-removal USB file/execution evidence from:
  - HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2
  - HKLM\\SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices
  - Binary [MS-SHLLINK] .lnk files (VolumeSerialNumber, VolumeLabel, DriveType, TrackerDataBlock)
  - Jump Lists (AutomaticDestinations)
  - Windows Prefetch (*.pf including Win10/11 MAM XPRESS decompression)
  - NTFS $UsnJrnl write-burst telemetry (fsutil usn readjournal)
"""
import ctypes
import glob
import logging
import os
import re
import struct
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..core.device import USBDevice

log = logging.getLogger("scanner")

_SHLLINK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_DRIVE_REMOVABLE = 2
_SKIP_SIDS = {".DEFAULT", "S-1-5-18", "S-1-5-19", "S-1-5-20"}


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("latin-1", errors="ignore")


def _read_wstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset + 1 >= len(buf):
        return ""
    pos = offset
    while pos + 1 < len(buf):
        if buf[pos:pos + 2] == b"\x00\x00":
            break
        pos += 2
    return buf[offset:pos].decode("utf-16le", errors="ignore")


def parse_lnk_binary(raw: bytes, lnk_name: str = "") -> Optional[Dict[str, Any]]:
    """
    Parse a Windows [MS-SHLLINK] binary payload into target path, volume serial,
    drive type, arguments, and TrackerDataBlock NetBIOS machine ID.
    """
    if not raw or len(raw) < 76:
        return None
    header_size = struct.unpack_from("<I", raw, 0)[0]
    if header_size != 0x4C or raw[4:20] != _SHLLINK_CLSID:
        return None

    link_flags = struct.unpack_from("<I", raw, 20)[0]
    file_size = struct.unpack_from("<I", raw, 52)[0]
    has_id_list = bool(link_flags & 0x01)
    has_link_info = bool(link_flags & 0x02)
    has_name = bool(link_flags & 0x04)
    has_rel_path = bool(link_flags & 0x08)
    has_work_dir = bool(link_flags & 0x10)
    has_args = bool(link_flags & 0x20)
    has_icon = bool(link_flags & 0x40)
    is_unicode = bool(link_flags & 0x80)

    pos = 76
    if has_id_list:
        if pos + 2 > len(raw):
            return None
        id_list_size = struct.unpack_from("<H", raw, pos)[0]
        pos += 2 + id_list_size

    drive_type: Optional[int] = None
    volume_serial: Optional[str] = None
    volume_label: str = ""
    local_base_path: str = ""

    if has_link_info and pos + 28 <= len(raw):
        li_start = pos
        li_size, li_hdr_size, li_flags = struct.unpack_from("<III", raw, li_start)
        if li_size >= 28 and li_start + li_size <= len(raw):
            li_buf = raw[li_start:li_start + li_size]
            vol_id_off = struct.unpack_from("<I", li_buf, 12)[0]
            base_path_off = struct.unpack_from("<I", li_buf, 16)[0]
            base_path_u_off = struct.unpack_from("<I", li_buf, 28)[0] if li_hdr_size >= 0x24 and len(li_buf) >= 36 else 0

            if li_flags & 0x01:
                if base_path_u_off:
                    local_base_path = _read_wstr(li_buf, base_path_u_off)
                if not local_base_path and base_path_off:
                    local_base_path = _read_cstr(li_buf, base_path_off)

                if vol_id_off and vol_id_off + 16 <= len(li_buf):
                    v_buf = li_buf[vol_id_off:]
                    v_size, drv_type, drv_serial, lbl_off = struct.unpack_from("<IIII", v_buf, 0)
                    drive_type = drv_type
                    if drv_serial:
                        volume_serial = f"{drv_serial:08X}"
                    if lbl_off == 0x14 and len(v_buf) >= 20:
                        lbl_u_off = struct.unpack_from("<I", v_buf, 16)[0]
                        volume_label = _read_wstr(v_buf, lbl_u_off)
                    elif lbl_off and lbl_off < v_size:
                        volume_label = _read_cstr(v_buf, lbl_off)
            pos += li_size

    # StringData section
    str_values: Dict[str, str] = {}
    for flag, key in (
        (has_name, "name"),
        (has_rel_path, "relative_path"),
        (has_work_dir, "working_dir"),
        (has_args, "arguments"),
        (has_icon, "icon_location"),
    ):
        if not flag or pos + 2 > len(raw):
            continue
        char_count = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
        byte_len = char_count * (2 if is_unicode else 1)
        if pos + byte_len > len(raw):
            break
        slice_b = raw[pos:pos + byte_len]
        str_values[key] = slice_b.decode("utf-16le" if is_unicode else "latin-1", errors="ignore")
        pos += byte_len

    # ExtraData blocks (TrackerDataBlock = 0xA0000003)
    machine_id = ""
    while pos + 8 <= len(raw):
        blk_size = struct.unpack_from("<I", raw, pos)[0]
        if blk_size < 4 or pos + blk_size > len(raw):
            break
        blk_sig = struct.unpack_from("<I", raw, pos + 4)[0]
        if blk_sig == 0xA0000003 and blk_size >= 28:
            machine_id = raw[pos + 16:pos + 32].split(b"\x00", 1)[0].decode("latin-1", errors="ignore").strip()
        pos += blk_size

    return {
        "lnk_name": lnk_name,
        "local_base_path": local_base_path,
        "drive_type": drive_type,
        "is_removable": drive_type == _DRIVE_REMOVABLE,
        "volume_serial": volume_serial,
        "volume_label": volume_label,
        "file_size": file_size,
        "relative_path": str_values.get("relative_path", ""),
        "working_dir": str_values.get("working_dir", ""),
        "arguments": str_values.get("arguments", ""),
        "machine_id": machine_id,
    }


class WindowsUserArtifactAnalyzer:
    """
    Correlates Windows user attribution (MountPoints2, Portable Devices) and
    post-removal file/execution evidence (binary .lnk, Jump Lists, Prefetch, $UsnJrnl).
    """

    def __init__(self):
        self.collection_warnings: List[str] = []

    def _warn(self, msg: str) -> None:
        if msg and msg not in self.collection_warnings:
            self.collection_warnings.append(msg)

    # 1. MountPoints2 & Portable Devices Attribution
    @staticmethod
    def _extract_mounted_volumes_from_reg(reg) -> Dict[str, str]:
        """Return {volume_guid_lower: decoded_target_string_lower} from SYSTEM\\MountedDevices."""
        import winreg
        volumes: Dict[str, str] = {}
        try:
            with winreg.OpenKey(reg, r"SYSTEM\MountedDevices") as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    name, val, _ = winreg.EnumValue(key, i)
                    m = re.search(r"Volume(\{[0-9a-fA-F-]+\})", name)
                    if m and isinstance(val, bytes):
                        guid = m.group(1).lower()
                        vstr = val.decode("utf-16le", errors="ignore").lower()
                        volumes[guid] = vstr
        except Exception as e:
            log.debug("MountedDevices Volume GUID enumeration skipped: %s", e)
        return volumes

    @staticmethod
    def _read_sid_usernames(reg) -> Dict[str, str]:
        """Map Windows user SIDs to profile account names via HKLM ProfileList."""
        import winreg
        sid_map: Dict[str, str] = {}
        try:
            with winreg.OpenKey(reg, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList") as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    sid = winreg.EnumKey(key, i)
                    if sid in _SKIP_SIDS:
                        continue
                    with winreg.OpenKey(key, sid) as s_key:
                        try:
                            prof_path, _ = winreg.QueryValueEx(s_key, "ProfileImagePath")
                            if isinstance(prof_path, str) and prof_path.strip():
                                sid_map[sid] = os.path.basename(prof_path.rstrip("\\/"))
                        except OSError:
                            continue
        except Exception as e:
            log.debug("ProfileList SID lookup skipped: %s", e)
        return sid_map

    @staticmethod
    def _read_hku_mountpoints2() -> Dict[str, List[str]]:
        """Read {sid: [volume_guid_lower, ...]} from HKEY_USERS\\<SID>\\...\\MountPoints2."""
        import winreg
        sid_to_guids: Dict[str, List[str]] = {}
        try:
            with winreg.ConnectRegistry(None, winreg.HKEY_USERS) as hku:
                for i in range(winreg.QueryInfoKey(hku)[0]):
                    sid = winreg.EnumKey(hku, i)
                    if sid in _SKIP_SIDS or sid.endswith("_Classes"):
                        continue
                    mp_sub = rf"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"
                    try:
                        with winreg.OpenKey(hku, mp_sub) as mp_key:
                            guids: List[str] = []
                            for j in range(winreg.QueryInfoKey(mp_key)[0]):
                                sub = winreg.EnumKey(mp_key, j)
                                if sub.startswith("{") and sub.endswith("}"):
                                    guids.append(sub.lower())
                            if guids:
                                sid_to_guids[sid] = guids
                    except OSError:
                        continue
        except Exception as e:
            log.debug("HKEY_USERS MountPoints2 scan skipped: %s", e)
        return sid_to_guids

    @staticmethod
    def _read_portable_devices(reg) -> Dict[str, str]:
        """Read MTP/PTP device friendly names from Windows Portable Devices."""
        import winreg
        out: Dict[str, str] = {}
        try:
            with winreg.OpenKey(reg, r"SOFTWARE\Microsoft\Windows Portable Devices\Devices") as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    dev_key_name = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, dev_key_name) as dk:
                        try:
                            fname, _ = winreg.QueryValueEx(dk, "FriendlyName")
                            if isinstance(fname, str) and fname.strip():
                                out[dev_key_name.lower()] = fname.strip()
                        except OSError:
                            continue
        except Exception as e:
            log.debug("Windows Portable Devices read skipped: %s", e)
        return out

    def correlate_mountpoints2(
        self,
        devices: List[USBDevice],
        mounted_volumes: Dict[str, str],
        sid_to_guids: Dict[str, List[str]],
        sid_to_user: Dict[str, str],
        portable_devices: Optional[Dict[str, str]] = None,
    ) -> None:
        """Correlate MountPoints2 Volume GUIDs and Portable Devices onto USBDevice records."""
        guid_to_users: Dict[str, List[str]] = {}
        for sid, guids in sid_to_guids.items():
            uname = sid_to_user.get(sid, sid)
            for g in guids:
                guid_to_users.setdefault(g.lower(), [])
                if uname not in guid_to_users[g.lower()]:
                    guid_to_users[g.lower()].append(uname)

        for d in devices:
            ser_lo = (d.serial_number or "").lower().strip()
            parent_lo = str((d.properties or {}).get("parent_id_prefix") or "").lower().strip()

            if len(ser_lo) >= 4:
                for v_guid, v_target in mounted_volumes.items():
                    matched = ser_lo in v_target or (parent_lo and len(parent_lo) >= 4 and parent_lo in v_target)
                    if matched:
                        vguids = d.properties.setdefault("volume_guids", [])
                        if v_guid not in vguids:
                            vguids.append(v_guid)
                        for uname in guid_to_users.get(v_guid, []):
                            users = d.properties.setdefault("users", [])
                            if uname not in users:
                                users.append(uname)
                            if not d.properties.get("first_user"):
                                d.properties["first_user"] = uname

            if portable_devices and len(ser_lo) >= 4:
                for pkey, pfriendly in portable_devices.items():
                    if ser_lo in pkey:
                        if not d.friendly_name or "Unknown" in d.friendly_name or d.friendly_name == "USB Device":
                            d.friendly_name = pfriendly
                        if not d.device_type or d.device_type in ("USB Device", "USB Composite"):
                            d.device_type = "Portable Device"

    # 2. Binary .lnk & Jump List Correlation
    def correlate_lnk_and_jumplists(
        self,
        devices: List[USBDevice],
        recent_dir: Optional[str] = None,
    ) -> None:
        """Parse Recent .lnk files and AutomaticDestinations Jump Lists for USB evidence."""
        if recent_dir is None:
            appdata = os.environ.get("APPDATA")
            if not appdata:
                return
            recent_dir = os.path.join(appdata, "Microsoft", "Windows", "Recent")
        if not os.path.isdir(recent_dir):
            return

        lnk_records: List[Dict[str, Any]] = []
        lnk_paths = sorted(
            glob.glob(os.path.join(recent_dir, "*.lnk")),
            key=lambda p: os.path.getmtime(p),
            reverse=True,
        )[:300]

        for lpath in lnk_paths:
            try:
                with open(lpath, "rb") as fh:
                    raw = fh.read(262144)
                parsed = parse_lnk_binary(raw, lnk_name=os.path.basename(lpath))
                if parsed:
                    lnk_records.append(parsed)
            except OSError:
                continue

        # Parse AutomaticDestinations Jump Lists
        auto_dir = os.path.join(recent_dir, "AutomaticDestinations")
        if os.path.isdir(auto_dir):
            for jpath in glob.glob(os.path.join(auto_dir, "*.automaticDestinations-ms"))[:100]:
                lnk_records.extend(self._extract_jumplist_lnks(jpath))

        self.apply_lnk_records(devices, lnk_records)

    def _extract_jumplist_lnks(self, jpath: str) -> List[Dict[str, Any]]:
        """Extract embedded [MS-SHLLINK] payloads from an AutomaticDestinations file."""
        records: List[Dict[str, Any]] = []
        jname = os.path.basename(jpath)
        try:
            import olefile
            if olefile.isOleFile(jpath):
                with olefile.OleFileIO(jpath) as ole:
                    for stream in ole.listdir():
                        data = ole.openstream(stream).read()
                        if len(data) >= 76 and data[:4] == b"\x4c\x00\x00\x00":
                            parsed = parse_lnk_binary(data, lnk_name=f"{jname}:{'/'.join(stream)}")
                            if parsed:
                                records.append(parsed)
                return records
        except ImportError:
            pass
        except Exception as e:
            log.debug("olefile Jump List read failed (%s): %s", jpath, e)

        # Pure-Python fallback: locate embedded SHLLINK headers inside the OLE binary
        try:
            with open(jpath, "rb") as fh:
                blob = fh.read(2 * 1024 * 1024)
            marker = b"\x4c\x00\x00\x00" + _SHLLINK_CLSID
            idx = 0
            while len(records) < 30:
                pos = blob.find(marker, idx)
                if pos == -1:
                    break
                parsed = parse_lnk_binary(blob[pos:pos + 65536], lnk_name=jname)
                if parsed:
                    records.append(parsed)
                idx = pos + 76
        except OSError:
            pass
        return records

    @staticmethod
    def apply_lnk_records(devices: List[USBDevice], lnk_records: List[Dict[str, Any]]) -> None:
        """Match parsed binary LNK/Jump List entries to USB devices."""
        if not lnk_records:
            return

        for d in devices:
            drives = [
                dl.strip().rstrip("\\").upper()
                for dl in (d.drive_letter or "").split(",")
                if dl.strip() and dl.strip().rstrip("\\").upper() != "C:"
            ]
            known_vserials = {vs.upper() for vs in d.properties.get("volume_serials", [])}
            is_storage = d.device_class == "Mass Storage" or d.device_type == "Storage" or bool(drives)

            for rec in lnk_records:
                lpath = (rec.get("local_base_path") or "").strip()
                lpath_up = lpath.upper()
                vser = (rec.get("volume_serial") or "").upper()
                is_rem = bool(rec.get("is_removable"))

                drive_match = any(lpath_up.startswith(dr + "\\") for dr in drives) if drives else False
                vser_match = bool(vser and vser in known_vserials)
                # Link removable LNK entries if device is live/storage or shares drive letter
                if drive_match or vser_match or (is_rem and is_storage and not drives and vser and d.properties.get("is_live")):
                    entry = f"{rec['lnk_name']} -> {lpath or rec.get('relative_path') or '?'}"
                    if vser:
                        entry += f" [Vol:{vser}]"
                    recent = d.properties.setdefault("recent_files", [])
                    if entry not in recent and len(recent) < 15:
                        recent.append(entry)
                    if vser:
                        vs_list = d.properties.setdefault("volume_serials", [])
                        if vser not in vs_list:
                            vs_list.append(vser)
                    if rec.get("machine_id"):
                        mids = d.properties.setdefault("lnk_machine_ids", [])
                        if rec["machine_id"] not in mids:
                            mids.append(rec["machine_id"])
                    if rec.get("arguments") and re.search(
                        r"(powershell|cmd\.exe|mshta|wscript|certutil|-enc)",
                        rec["arguments"],
                        re.IGNORECASE,
                    ):
                        alerts = d.properties.setdefault("lnk_suspicious_targets", [])
                        msg = f"{rec['lnk_name']}: {rec['arguments'][:120]}"
                        if msg not in alerts:
                            alerts.append(msg)

    # 3. Windows Prefetch (*.pf) Parser
    @staticmethod
    def _decompress_prefetch(raw: bytes) -> bytes:
        """Decompress Win10/11 MAM Prefetch payload via ntdll!RtlDecompressBufferEx if needed."""
        if len(raw) >= 8 and raw[:3] == b"MAM":
            if os.name != "nt":
                return b""
            try:
                uncomp_size = struct.unpack_from("<I", raw, 4)[0]
                if uncomp_size <= 0 or uncomp_size > 16 * 1024 * 1024:
                    return b""
                comp_data = raw[8:]
                ntdll = ctypes.windll.ntdll
                ws_size = ctypes.c_ulong(0)
                frag_size = ctypes.c_ulong(0)
                # COMPRESSION_FORMAT_XPRESS_HUFF = 4
                status = ntdll.RtlGetCompressionWorkSpaceSize(4, ctypes.byref(ws_size), ctypes.byref(frag_size))
                if status != 0:
                    return b""
                workspace = ctypes.create_string_buffer(ws_size.value)
                out_buf = ctypes.create_string_buffer(uncomp_size)
                final_size = ctypes.c_ulong(0)
                status = ntdll.RtlDecompressBufferEx(
                    4,
                    out_buf,
                    uncomp_size,
                    comp_data,
                    len(comp_data),
                    ctypes.byref(final_size),
                    workspace,
                )
                if status == 0:
                    return out_buf.raw[:final_size.value]
            except Exception as e:
                log.debug("Prefetch MAM decompression skipped: %s", e)
            return b""
        if len(raw) >= 8 and raw[4:8] == b"SCCA":
            return raw
        return b""

    def extract_prefetch_references(self, pf_dir: Optional[str] = None) -> List[Dict[str, str]]:
        """Extract executable names and referenced paths/volume serials from Prefetch files."""
        if pf_dir is None:
            windir = os.environ.get("WINDIR", r"C:\Windows")
            pf_dir = os.path.join(windir, "Prefetch")
        if not os.path.isdir(pf_dir):
            return []

        refs: List[Dict[str, str]] = []
        try:
            pf_files = sorted(
                glob.glob(os.path.join(pf_dir, "*.pf")),
                key=lambda p: os.path.getmtime(p),
                reverse=True,
            )[:250]
        except PermissionError:
            self._warn(f"ACCESS_DENIED: Cannot enumerate Prefetch directory {pf_dir}")
            return []

        for pf in pf_files:
            try:
                with open(pf, "rb") as fh:
                    raw = fh.read(1024 * 1024)
                buf = self._decompress_prefetch(raw)
                if not buf:
                    continue
                text = buf.decode("utf-16le", errors="ignore")
                vol_matches = re.findall(r"\\VOLUME\{([0-9a-fA-F-]+)\}\\([^\x00\r\n]{1,140})", text)
                drv_matches = re.findall(r"([D-Zd-z]:\\[^\x00\r\n]{1,140}\.EXE)", text, re.IGNORECASE)
                for vguid, rel in vol_matches:
                    refs.append({"pf": os.path.basename(pf), "volume_guid": "{" + vguid.lower() + "}", "path": rel})
                for dpath in drv_matches:
                    refs.append({"pf": os.path.basename(pf), "volume_guid": "", "path": dpath})
            except PermissionError:
                self._warn(f"ACCESS_DENIED: Cannot read Prefetch files in {pf_dir}")
                break
            except OSError:
                continue
        return refs

    @staticmethod
    def apply_prefetch_references(devices: List[USBDevice], pf_refs: List[Dict[str, str]]) -> None:
        """Correlate Prefetch executable/volume references onto USBDevice records."""
        for d in devices:
            vguids = {g.lower() for g in d.properties.get("volume_guids", [])}
            drives = [
                dl.strip().rstrip("\\").upper()
                for dl in (d.drive_letter or "").split(",")
                if dl.strip() and dl.strip().rstrip("\\").upper() != "C:"
            ]
            for ref in pf_refs:
                vg = (ref.get("volume_guid") or "").lower()
                p_up = (ref.get("path") or "").upper()
                if (vg and vg in vguids) or (drives and any(p_up.startswith(dr + "\\") for dr in drives)):
                    entry = f"{ref['pf']} -> {ref['path']}"
                    ex_list = d.properties.setdefault("executed_from_usb", [])
                    if entry not in ex_list and len(ex_list) < 15:
                        ex_list.append(entry)

    # 4. NTFS $UsnJrnl Write-Burst Telemetry
    @staticmethod
    def parse_usn_journal_lines(lines: List[str], drive: str, burst_threshold: int = 25) -> Optional[str]:
        """
        Inspect `fsutil usn readjournal <drive> csv` output lines for bulk
        FileCreate / DataExtend write bursts.
        """
        write_count = 0
        sample_files: List[str] = []
        for raw in lines:
            line = raw.strip()
            if not line:
                continue
            low = line.lower()
            if "file create" in low or "data extend" in low or "data overwrite" in low:
                write_count += 1
                parts = [p.strip().strip('"') for p in line.split(",")]
                if len(parts) >= 2 and parts[1] and len(sample_files) < 3:
                    sample_files.append(parts[1])
        if write_count >= burst_threshold:
            samples = f" (e.g. {', '.join(sample_files)})" if sample_files else ""
            return f"USN_EXFIL_BURST: {write_count} NTFS file write/extend records on {drive}{samples}"
        return None

    def scan_usn_journals(self, devices: List[USBDevice]) -> None:
        """Query NTFS $UsnJrnl on mounted USB drives via fsutil (non-destructive)."""
        for d in devices:
            if not d.drive_letter:
                continue
            for dl in d.drive_letter.split(","):
                drv = dl.strip().rstrip("\\")
                if not drv or drv.upper() == "C:" or len(drv) != 2 or drv[1] != ":":
                    continue
                try:
                    res = subprocess.run(
                        ["fsutil", "usn", "readjournal", drv, "csv"],
                        capture_output=True,
                        text=True,
                        timeout=6,
                    )
                    if res.returncode == 0 and res.stdout:
                        lines = res.stdout.splitlines()[-500:]
                        alert = self.parse_usn_journal_lines(lines, drv)
                        if alert:
                            exfil = d.properties.setdefault("exfiltration_alerts", [])
                            if alert not in exfil:
                                exfil.append(alert)
                except Exception as e:
                    log.debug("USN journal check skipped on %s: %s", drv, e)

    # Orchestrator
    def enrich_devices(self, devices: List[USBDevice]) -> None:
        """Run all Phase 3 Windows user-attribution and post-removal artifact parsers."""
        if not devices:
            return
        try:
            import winreg
            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as reg:
                mounted_vols = self._extract_mounted_volumes_from_reg(reg)
                sid_to_user = self._read_sid_usernames(reg)
                portable = self._read_portable_devices(reg)
            sid_to_guids = self._read_hku_mountpoints2()
            self.correlate_mountpoints2(devices, mounted_vols, sid_to_guids, sid_to_user, portable)
        except Exception as e:
            log.debug("MountPoints2 correlation skipped: %s", e)

        self.correlate_lnk_and_jumplists(devices)
        pf_refs = self.extract_prefetch_references()
        if pf_refs:
            self.apply_prefetch_references(devices, pf_refs)
        self.scan_usn_journals(devices)
