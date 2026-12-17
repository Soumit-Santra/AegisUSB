"""
AegisUSB Engines: Windows DFIR Artifact Parsers.

Parses authentic Windows forensic sources for USB timelines, offline disk
geometry, and user attribution:
  - C:\\Windows\\INF\\setupapi.dev*.log (first-ever device install)
  - Microsoft-Windows-DriverFrameworks-UserMode/Operational (2003/2004/2006/2010/2100-2102)
  - Microsoft-Windows-Partition/Diagnostic (1006: capacity & partition style)
  - Security (6416: PnP recognition + user, 4663: removable volume write telemetry)
"""
import glob
import logging
import os
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..core.device import USBDevice

log = logging.getLogger("scanner")

_FILETIME_EPOCH_DIFF = 11644473600


def parse_filetime_bytes(raw: bytes) -> Optional[datetime]:
    """Parse an 8-byte little-endian Windows FILETIME into UTC datetime."""
    try:
        if not raw or len(raw) < 8:
            return None
        ft = struct.unpack("<Q", raw[:8])[0]
        if ft <= 0:
            return None
        ts = (ft / 10_000_000) - _FILETIME_EPOCH_DIFF
        if ts <= 0:
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OSError, OverflowError, ValueError, struct.error):
        return None


def _parse_utc_iso(ts_str: str) -> Optional[datetime]:
    """Parse EVTX SystemTime ISO-8601 string (e.g., 2026-12-16T08:03:31.123456Z) to UTC."""
    if not ts_str:
        return None
    try:
        s = ts_str.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        # Python < 3.11 or 7-digit fractional seconds trim
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", s)
        if m:
            base, frac, tz = m.groups()
            frac_norm = f".{frac[:6]}" if frac else ""
            s = f"{base}{frac_norm}{tz or '+00:00'}"
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _fmt_size_bytes(size_val: Any) -> str:
    try:
        val = float(size_val)
        if val <= 0:
            return "Unknown"
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if val < 1024:
                return f"{val:.1f} {unit}"
            val /= 1024
        return f"{val:.1f} PB"
    except (TypeError, ValueError):
        return "Unknown"


def _clean_serial_token(raw_serial: str) -> str:
    s = (raw_serial or "").strip()
    if not s:
        return ""
    parts = s.split("&")
    if len(parts) > 1 and parts[0].isdigit() and len(parts[0]) <= 2:
        return "&".join(parts[:3]) if len(parts) >= 3 else s
    return parts[0]


def _extract_pnp_vid_pid_serial(text: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Extract (vid, pid, serial) from a Windows PnP InstanceId string."""
    if not text:
        return None, None, None
    vid_m = re.search(r"VID_([0-9A-Fa-f]{4})", text)
    pid_m = re.search(r"PID_([0-9A-Fa-f]{4})", text)
    vid = vid_m.group(1).lower() if vid_m else None
    pid = pid_m.group(1).lower() if pid_m else None

    # Standard USB\VID_xxxx&PID_yyyy\SERIAL or USBSTOR\DISK&...\SERIAL
    parts = re.split(r"[\\/]+", text.strip())
    serial = _clean_serial_token(parts[-1]) if len(parts) >= 3 else None
    return vid, pid, serial


class WindowsArtifactParser:
    """
    Correlates setupapi.dev.log, Windows Event Logs (.evtx via wevtutil/XML),
    and Registry Properties\\{83da6326-...} timestamps onto discovered USBDevices.
    """

    ARRIVAL_EVENT_IDS = {"2003", "2004", "2006", "2010"}
    REMOVAL_EVENT_IDS = {"2100", "2101", "2102"}

    _RE_SETUPAPI_HDR = re.compile(
        r"^>>>\s+\[Device Install.*?-\s+([^\]]+)\]", re.IGNORECASE
    )
    _RE_SETUPAPI_TIME = re.compile(
        r"^>>>\s+Section start\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)",
        re.IGNORECASE,
    )

    def __init__(self):
        self.collection_warnings: List[str] = []

    def _warn(self, msg: str) -> None:
        if msg and msg not in self.collection_warnings:
            self.collection_warnings.append(msg)

    # 1. SetupAPI Dev Log Parser
    def parse_setupapi_lines(self, lines: List[str]) -> List[Dict[str, Any]]:
        """Parse setupapi.dev.log text lines into structured USB install records."""
        records: List[Dict[str, Any]] = []
        current_instance: Optional[str] = None

        for raw in lines:
            line = raw.strip()
            m_hdr = self._RE_SETUPAPI_HDR.match(line)
            if m_hdr:
                cand = m_hdr.group(1).strip()
                if "USB" in cand.upper() or "HID" in cand.upper():
                    current_instance = cand
                else:
                    current_instance = None
                continue

            if current_instance:
                m_ts = self._RE_SETUPAPI_TIME.match(line)
                if m_ts:
                    ts_raw = m_ts.group(1)
                    try:
                        fmt = "%Y/%m/%d %H:%M:%S.%f" if "." in ts_raw else "%Y/%m/%d %H:%M:%S"
                        local_dt = datetime.strptime(ts_raw, fmt)
                        utc_dt = local_dt.astimezone(timezone.utc)
                        vid, pid, serial = _extract_pnp_vid_pid_serial(current_instance)
                        if serial or (vid and pid):
                            records.append({
                                "instance_id": current_instance,
                                "vid": vid,
                                "pid": pid,
                                "serial": serial,
                                "timestamp": utc_dt,
                                "source": "setupapi.dev.log",
                            })
                    except ValueError:
                        pass
                    current_instance = None
        return records

    def scan_setupapi_logs(self, inf_dir: Optional[str] = None) -> List[Dict[str, Any]]:
        """Read C:\\Windows\\INF\\setupapi.dev*.log on Windows."""
        if inf_dir is None:
            windir = os.environ.get("WINDIR", r"C:\Windows")
            inf_dir = os.path.join(windir, "INF")
        if not os.path.isdir(inf_dir):
            self._warn(f"SETUPAPI_MISSING: Directory not found: {inf_dir}")
            return []

        log_files = sorted(glob.glob(os.path.join(inf_dir, "setupapi.dev*.log")))
        if not log_files:
            self._warn(f"SETUPAPI_MISSING: No setupapi.dev*.log files found in {inf_dir}")
            return []

        all_records: List[Dict[str, Any]] = []
        for lpath in log_files:
            try:
                with open(lpath, "r", encoding="utf-8", errors="ignore") as fh:
                    all_records.extend(self.parse_setupapi_lines(fh.readlines()))
            except PermissionError:
                self._warn(f"ACCESS_DENIED: Cannot read {lpath}")
            except OSError as e:
                log.debug("SetupAPI read error (%s): %s", lpath, e)
        return all_records

    # 2. Windows Event Log (.evtx via wevtutil XML)
    def _query_evtx_xml(self, channel: str, xpath: str, max_events: int = 300) -> Optional[str]:
        """Query a Windows Event Log channel via wevtutil as an <Events> XML wrapper."""
        try:
            cmd = [
                "wevtutil",
                "qe",
                channel,
                f"/q:{xpath}",
                "/f:xml",
                "/rd:true",
                f"/c:{max_events}",
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
            if res.returncode != 0:
                err = (res.stderr or "").strip()
                if "Access is denied" in err or "privilege" in err.lower():
                    self._warn(f"ACCESS_DENIED: Event Log '{channel}' requires higher privileges.")
                elif err:
                    self._warn(f"EVTX_UNAVAILABLE: Channel '{channel}' query returned: {err.splitlines()[0]}")
                return None
            out = (res.stdout or "").strip()
            return f"<Events>{out}</Events>" if out else "<Events></Events>"
        except FileNotFoundError:
            return None
        except Exception as e:
            self._warn(f"EVTX_ERROR: Failed querying '{channel}': {e}")
            return None

    @staticmethod
    def _xml_event_fields(ev_elem: ET.Element) -> Tuple[str, Optional[datetime], Dict[str, str]]:
        """Extract (event_id, time_created_utc, data_fields) from an <Event> XML element."""
        ns = ""
        if ev_elem.tag.startswith("{"):
            ns = ev_elem.tag.split("}", 1)[0] + "}"

        sys_elem = ev_elem.find(f"{ns}System")
        ev_id = ""
        tc_dt: Optional[datetime] = None
        if sys_elem is not None:
            eid_el = sys_elem.find(f"{ns}EventID")
            if eid_el is not None and eid_el.text:
                ev_id = eid_el.text.strip()
            tc_el = sys_elem.find(f"{ns}TimeCreated")
            if tc_el is not None:
                tc_dt = _parse_utc_iso(tc_el.attrib.get("SystemTime", ""))

        data_map: Dict[str, str] = {}
        ev_data = ev_elem.find(f"{ns}EventData")
        if ev_data is not None:
            for d in ev_data.findall(f"{ns}Data"):
                name = d.attrib.get("Name")
                val = (d.text or "").strip()
                if name:
                    data_map[name] = val
                elif val:
                    data_map.setdefault("_unnamed", val)

        user_data = ev_elem.find(f"{ns}UserData")
        if user_data is not None:
            for node in user_data.iter():
                tag_name = node.tag.split("}")[-1]
                if node.text and node.text.strip():
                    data_map[tag_name] = node.text.strip()
                for attr_k, attr_v in node.attrib.items():
                    if attr_v:
                        data_map.setdefault(attr_k, attr_v)

        return ev_id, tc_dt, data_map

    def parse_driver_frameworks_xml(self, xml_text: str) -> List[Dict[str, Any]]:
        """Parse DriverFrameworks-UserMode/Operational XML events (2003-2010, 2100-2102)."""
        records: List[Dict[str, Any]] = []
        if not xml_text:
            return records
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as e:
            log.debug("DriverFrameworks XML parse error: %s", e)
            return records

        for ev in root:
            ev_id, tc_dt, data = self._xml_event_fields(ev)
            if not tc_dt:
                continue
            inst = data.get("InstanceId") or data.get("instanceId") or data.get("DeviceInstanceId") or ""
            vid, pid, serial = _extract_pnp_vid_pid_serial(inst)
            if not (serial or (vid and pid)):
                continue
            if ev_id in self.ARRIVAL_EVENT_IDS:
                kind = "ARRIVAL"
            elif ev_id in self.REMOVAL_EVENT_IDS:
                kind = "REMOVAL"
            else:
                continue
            records.append({
                "event_id": ev_id,
                "kind": kind,
                "timestamp": tc_dt,
                "instance_id": inst,
                "vid": vid,
                "pid": pid,
                "serial": serial,
                "source": f"DriverFrameworks {ev_id}",
            })
        return records

    def parse_partition_diagnostic_xml(self, xml_text: str) -> List[Dict[str, Any]]:
        """Parse Partition/Diagnostic Event 1006 XML for disk geometry and serials."""
        records: List[Dict[str, Any]] = []
        if not xml_text:
            return records
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as e:
            log.debug("Partition Diagnostic XML parse error: %s", e)
            return records

        for ev in root:
            ev_id, tc_dt, data = self._xml_event_fields(ev)
            if ev_id != "1006":
                continue
            serial = _clean_serial_token(data.get("SerialNumber", ""))
            cap_str = data.get("Capacity") or "0"
            pstyle = data.get("PartitionStyle", "")
            style_label = "MBR" if pstyle == "0" else ("GPT" if pstyle == "1" else None)
            vbr0 = data.get("Vbr0") or ""
            boot_sig = "55AA" in vbr0.upper() or bool(data.get("Bootable"))
            if not serial and not data.get("Model"):
                continue
            records.append({
                "event_id": "1006",
                "timestamp": tc_dt,
                "serial": serial,
                "manufacturer": data.get("Manufacturer") or "",
                "model": data.get("Model") or "",
                "capacity_bytes": int(cap_str) if cap_str.isdigit() else 0,
                "size_human": _fmt_size_bytes(cap_str),
                "partition_style": style_label,
                "vbr_boot_sig": boot_sig,
                "source": "Partition/Diagnostic 1006",
            })
        return records

    def parse_security_events_xml(self, xml_text: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Parse Security.evtx 6416 (device recognition) and 4663 (object write access)."""
        recognitions: List[Dict[str, Any]] = []
        writes: List[Dict[str, Any]] = []
        if not xml_text:
            return recognitions, writes
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as e:
            log.debug("Security EVTX XML parse error: %s", e)
            return recognitions, writes

        for ev in root:
            ev_id, tc_dt, data = self._xml_event_fields(ev)
            user = data.get("SubjectUserName", "")
            domain = data.get("SubjectDomainName", "")
            full_user = f"{domain}\\{user}" if domain and user else user

            if ev_id == "6416":
                dev_id = data.get("DeviceId", "")
                vid, pid, serial = _extract_pnp_vid_pid_serial(dev_id)
                if serial or (vid and pid):
                    recognitions.append({
                        "event_id": "6416",
                        "timestamp": tc_dt,
                        "device_id": dev_id,
                        "vid": vid,
                        "pid": pid,
                        "serial": serial,
                        "user": full_user,
                        "source": "Security 6416",
                    })
            elif ev_id == "4663":
                obj = data.get("ObjectName", "")
                mask = data.get("AccessMask", "").lower()
                # Check for WriteData (0x2) / AppendData (0x4)
                is_write = False
                try:
                    if mask:
                        m_int = int(mask, 16) if mask.startswith("0x") else int(mask)
                        is_write = bool(m_int & 0x6)
                except ValueError:
                    pass
                if obj and is_write:
                    writes.append({
                        "event_id": "4663",
                        "timestamp": tc_dt,
                        "object_name": obj,
                        "user": full_user,
                        "source": "Security 4663",
                    })
        return recognitions, writes

    # 3. Correlation & Timeline / Confidence Assembly
    @staticmethod
    def _matches_device(device: USBDevice, vid: Optional[str], pid: Optional[str], serial: Optional[str]) -> bool:
        d_ser = (device.serial_number or "").upper().strip()
        r_ser = (serial or "").upper().strip()
        if r_ser and d_ser and (r_ser == d_ser or r_ser in d_ser or d_ser in r_ser):
            if vid and device.vendor_id not in ("0000", "") and vid.lower() != device.vendor_id.lower():
                return False
            return True
        if vid and pid and device.vendor_id.lower() == vid.lower() and device.product_id.lower() == pid.lower():
            return not r_ser or not d_ser
        return False

    def enrich_devices(
        self,
        devices: List[USBDevice],
        setupapi_records: Optional[List[Dict[str, Any]]] = None,
        df_records: Optional[List[Dict[str, Any]]] = None,
        part_records: Optional[List[Dict[str, Any]]] = None,
        sec_recognitions: Optional[List[Dict[str, Any]]] = None,
        sec_writes: Optional[List[Dict[str, Any]]] = None,
        query_live_logs: bool = True,
    ) -> None:
        """Correlate all Windows forensic artifact streams onto USBDevice records."""
        if not devices:
            return

        if setupapi_records is None and query_live_logs:
            setupapi_records = self.scan_setupapi_logs()
        setupapi_records = setupapi_records or []

        if df_records is None and query_live_logs:
            xml = self._query_evtx_xml(
                "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
                "*[System[(EventID=2003 or EventID=2004 or EventID=2006 or EventID=2010 or EventID=2100 or EventID=2101 or EventID=2102)]]",
            )
            df_records = self.parse_driver_frameworks_xml(xml or "")
        df_records = df_records or []

        if part_records is None and query_live_logs:
            xml = self._query_evtx_xml(
                "Microsoft-Windows-Partition/Diagnostic",
                "*[System[(EventID=1006)]]",
            )
            part_records = self.parse_partition_diagnostic_xml(xml or "")
        part_records = part_records or []

        if (sec_recognitions is None or sec_writes is None) and query_live_logs:
            xml = self._query_evtx_xml(
                "Security",
                "*[System[(EventID=6416 or EventID=4663)]]",
            )
            sec_recognitions, sec_writes = self.parse_security_events_xml(xml or "")
        sec_recognitions = sec_recognitions or []
        sec_writes = sec_writes or []

        for d in devices:
            events: List[Tuple[datetime, str, str]] = []
            sources_seen = set()

            # Preserve Registry LastWrite or Properties 0064/0066/0067 already present on device
            prop_first = d.properties.get("reg_first_install")
            prop_arrival = d.properties.get("reg_last_arrival")
            prop_removal = d.properties.get("reg_last_removal")

            if isinstance(prop_first, datetime):
                events.append((prop_first, "FIRST_INSTALL (reg 0064)", "Registry 0064"))
                sources_seen.add("reg_0064")
            if isinstance(prop_arrival, datetime):
                events.append((prop_arrival, "LAST_ARRIVAL (reg 0066)", "Registry 0066"))
                sources_seen.add("reg_0066")
            if isinstance(prop_removal, datetime):
                events.append((prop_removal, "REMOVED (reg 0067)", "Registry 0067"))
                d.last_removed = prop_removal if not d.last_removed or prop_removal > d.last_removed else d.last_removed
                sources_seen.add("reg_0067")

            if d.last_connect:
                events.append((d.last_connect, "LAST_WRITE (registry)", "Registry LastWrite"))
                sources_seen.add("registry")

            # SetupAPI first-install records
            for rec in setupapi_records:
                if self._matches_device(d, rec.get("vid"), rec.get("pid"), rec.get("serial")):
                    ts = rec["timestamp"]
                    events.append((ts, "FIRST_INSTALL (setupapi)", "setupapi.dev.log"))
                    if not d.first_connect or ts < d.first_connect:
                        d.first_connect = ts
                    sources_seen.add("setupapi")

            # DriverFrameworks plug/unplug events
            for rec in df_records:
                if self._matches_device(d, rec.get("vid"), rec.get("pid"), rec.get("serial")):
                    ts = rec["timestamp"]
                    if rec["kind"] == "ARRIVAL":
                        events.append((ts, f"ARRIVAL (evtx {rec['event_id']})", rec["source"]))
                        if not d.first_connect or ts < d.first_connect:
                            d.first_connect = ts
                        if not d.last_connect or ts > d.last_connect:
                            d.last_connect = ts
                    else:
                        events.append((ts, f"REMOVAL (evtx {rec['event_id']})", rec["source"]))
                        if not d.last_removed or ts > d.last_removed:
                            d.last_removed = ts
                    sources_seen.add("evtx_df")

            # Partition/Diagnostic 1006 offline size & partition geometry
            size_source = "WMI Win32_DiskDrive" if (d.size and d.size != "Unknown") else None
            for rec in part_records:
                if self._matches_device(d, None, None, rec.get("serial")) or (
                    rec.get("model") and d.friendly_name and rec["model"].lower() in d.friendly_name.lower()
                ):
                    if (not d.size or d.size == "Unknown") and rec.get("size_human") != "Unknown":
                        d.size = rec["size_human"]
                        size_source = "Partition/Diagnostic 1006"
                    if rec.get("partition_style"):
                        d.properties["partition_style"] = rec["partition_style"]
                    if rec.get("timestamp"):
                        events.append((rec["timestamp"], "PARTITION (evtx 1006)", "Partition/Diagnostic 1006"))
                    sources_seen.add("evtx_part")

            # Security 6416 PnP user recognition
            for rec in sec_recognitions:
                if self._matches_device(d, rec.get("vid"), rec.get("pid"), rec.get("serial")):
                    user = rec.get("user")
                    if user:
                        users = d.properties.setdefault("users", [])
                        if user not in users:
                            users.append(user)
                        if not d.properties.get("first_user"):
                            d.properties["first_user"] = user
                    if rec.get("timestamp"):
                        events.append((rec["timestamp"], "RECOGNIZED (sec 6416)", "Security 6416"))
                    sources_seen.add("evtx_sec")

            # Security 4663 write telemetry mapped to mounted USB drive letters
            if d.drive_letter and sec_writes:
                drives = [dl.strip().rstrip("\\").upper() for dl in d.drive_letter.split(",") if dl.strip()]
                matched_writes = [
                    w for w in sec_writes
                    if any(w["object_name"].upper().startswith(dr) for dr in drives)
                ]
                if matched_writes:
                    writers = sorted({w["user"] for w in matched_writes if w.get("user")})
                    exfil = d.properties.setdefault("exfiltration_alerts", [])
                    msg = (
                        f"SECURITY_4663: {len(matched_writes)} write event(s) on "
                        f"{', '.join(drives)} by {', '.join(writers) or 'Unknown'}"
                    )
                    if msg not in exfil:
                        exfil.append(msg)
                    for w_user in writers:
                        users = d.properties.setdefault("users", [])
                        if w_user not in users:
                            users.append(w_user)
                    sources_seen.add("evtx_sec_4663")

            # Build deduplicated, chronologically sorted timeline
            if events:
                events.sort(key=lambda x: x[0])
                seen_tl = set()
                timeline = []
                for ts, label, src in events:
                    ts_utc = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
                    ts_local_str = ts_utc.astimezone().strftime("%Y-%m-%d  %H:%M:%S")
                    key = (ts_local_str, label)
                    if key in seen_tl:
                        continue
                    seen_tl.add(key)
                    timeline.append({
                        "timestamp": ts_local_str,
                        "timestamp_utc": ts_utc.isoformat(),
                        "event": label,
                        "source": src,
                    })
                d.properties["timeline"] = timeline

            # Confidence Score (0-100) + provenance metadata
            score = 0
            if d.vendor_id != "0000" and d.product_id != "0000" and d.serial_number:
                score += 20
            if "setupapi" in sources_seen or "reg_0064" in sources_seen:
                score += 25
            if "evtx_df" in sources_seen or "reg_0066" in sources_seen or "reg_0067" in sources_seen:
                score += 25
            if size_source:
                score += 15
            elif "registry" in sources_seen:
                score += 5
            if d.properties.get("users"):
                score += 15

            tl_sources = []
            if "setupapi" in sources_seen:
                tl_sources.append("setupapi.dev.log")
            if "evtx_df" in sources_seen:
                tl_sources.append("DriverFrameworks.evtx")
            if "reg_0064" in sources_seen or "reg_0066" in sources_seen:
                tl_sources.append("Reg Properties")
            if "registry" in sources_seen and not tl_sources:
                tl_sources.append("Registry LastWrite")

            d.properties["confidence_score"] = min(score, 100)
            d.properties["confidence"] = {
                "size": size_source or "Unavailable (unplugged)",
                "timeline": ", ".join(tl_sources) if tl_sources else "None",
            }
