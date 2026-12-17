"""
AegisUSB Engines: macOS Hardware Discovery & Forensic Artifacts.

Enumerates live and historical USB devices on macOS (Darwin):
  - `system_profiler SPUSBDataType -json` for live USB trees & /Volumes/* mounts
  - `diskutil info -plist` for volume size, filesystem, and bootable flags
  - `log show --predicate 'subsystem == "com.apple.usb"'` for historical plug/removal logs
"""
import json
import logging
import os
import plistlib
import re
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..core.device import USBDevice
from .baseline import WindowsDiscovery, _fmt_size

log = logging.getLogger("scanner")


class MacOSDiscovery:
    """Hardware discovery and timeline engine for macOS (Darwin)."""

    MICROCONTROLLER_VIDS = WindowsDiscovery.MICROCONTROLLER_VIDS

    def __init__(self):
        self.collection_warnings: List[str] = []

    def _warn(self, msg: str) -> None:
        if msg and msg not in self.collection_warnings:
            self.collection_warnings.append(msg)

    @staticmethod
    def _parse_hex_id(raw: Any) -> str:
        """Normalize values like '0x0781' or '0x05ac (Apple Inc.)' -> '0781'."""
        if not raw:
            return "0000"
        m = re.search(r"0x([0-9a-fA-F]{1,4})", str(raw))
        if m:
            return m.group(1).lower().zfill(4)
        m2 = re.search(r"([0-9a-fA-F]{4})", str(raw))
        return m2.group(1).lower() if m2 else "0000"

    @staticmethod
    def _clean_vendor_name(raw_mfr: Any, vid_raw: Any) -> Optional[str]:
        if raw_mfr and str(raw_mfr).strip():
            return str(raw_mfr).strip()
        if vid_raw:
            m = re.search(r"\(([^)]+)\)", str(vid_raw))
            if m:
                return m.group(1).strip()
        return None

    def _parse_spusb_items(self, items: List[Dict[str, Any]]) -> List[USBDevice]:
        """Recursively flatten system_profiler SPUSBDataType JSON items into USBDevices."""
        devices: List[USBDevice] = []

        def _walk(node: Dict[str, Any]):
            children = node.get("_items") or []
            vid = self._parse_hex_id(node.get("vendor_id"))
            pid = self._parse_hex_id(node.get("product_id"))
            name = (node.get("_name") or "").strip()

            # Skip root USB host controller buses that lack VID/PID
            if vid != "0000" or pid != "0000":
                serial = (node.get("serial_num") or "").strip()
                mfr = self._clean_vendor_name(node.get("manufacturer"), node.get("vendor_id"))
                bcd = str(node.get("bcd_device") or "").strip() or None

                mounts: List[str] = []
                sizes: List[str] = []
                filesystems: List[str] = []
                is_bootable = False

                def _extract_media(media_list: List[Dict[str, Any]]):
                    nonlocal is_bootable
                    for med in media_list:
                        if med.get("size_in_bytes"):
                            sizes.append(_fmt_size(str(med["size_in_bytes"])))
                        elif med.get("size"):
                            sizes.append(_fmt_size(str(med["size"])))
                        for vol in med.get("volumes") or []:
                            mp = vol.get("mount_point")
                            if mp and mp not in mounts:
                                mounts.append(mp)
                            fs = vol.get("file_system")
                            if fs and fs not in filesystems:
                                filesystems.append(fs)
                            if vol.get("size_in_bytes") and not sizes:
                                sizes.append(_fmt_size(str(vol["size_in_bytes"])))
                            if vol.get("bootable"):
                                is_bootable = True

                if isinstance(node.get("Media"), list):
                    _extract_media(node["Media"])
                if isinstance(node.get("volumes"), list):
                    _extract_media([{"volumes": node["volumes"]}])

                low_name = name.lower()
                child_names = " ".join(str(c.get("_name", "")).lower() for c in children)
                has_hid = any(k in low_name or k in child_names for k in ("keyboard", "mouse", "trackpad", "hid"))
                has_storage = bool(mounts) or bool(node.get("Media")) or "mass storage" in low_name or "flash" in low_name

                if "keyboard" in low_name:
                    dev_class, dev_type = "Keyboard", "HID"
                elif "mouse" in low_name or "trackpad" in low_name:
                    dev_class, dev_type = "Mice", "HID"
                elif "hid" in low_name:
                    dev_class, dev_type = "HID Device", "HID"
                elif has_storage:
                    dev_class, dev_type = "Mass Storage", "Storage"
                elif any(k in low_name for k in ("ethernet", "lan", "network", "wi-fi", "wireless", "rndis")):
                    dev_class, dev_type = "Network Adapter", "Network Adapter"
                elif "hub" in low_name:
                    dev_class, dev_type = "USB Hub", "Hub"
                else:
                    dev_class, dev_type = "USB Device", "USB Device"

                props: Dict[str, Any] = {"is_live": True}
                if node.get("bsd_name"):
                    props["bsd_name"] = node["bsd_name"]
                if vid in self.MICROCONTROLLER_VIDS:
                    props["microcontroller_vid"] = True
                    if dev_type == "USB Device":
                        dev_type = "Microcontroller"

                spoof_alerts: List[str] = []
                if has_hid and has_storage:
                    msg = f"COMPOUND_HID_STORAGE: macOS USB node '{name}' exposes both HID and Storage"
                    props["badusb_alert"] = msg
                    props["compound_classes"] = ["HID", "Mass Storage"]
                    spoof_alerts.append(msg)

                devices.append(USBDevice(
                    vendor_id=vid,
                    product_id=pid,
                    serial_number=serial or f"mac-{vid}-{pid}",
                    friendly_name=name or "USB Device",
                    vendor_name=mfr,
                    product_description=name or None,
                    size=sizes[0] if sizes else None,
                    version=bcd,
                    drive_letter=", ".join(mounts) if mounts else None,
                    file_system=", ".join(filesystems) if filesystems else None,
                    device_class=dev_class,
                    device_type=dev_type,
                    is_bootable=is_bootable or None,
                    last_connect=datetime.now(timezone.utc),
                    properties=props,
                    spoof_alerts=spoof_alerts,
                ))

            for ch in children:
                if isinstance(ch, dict):
                    _walk(ch)

        for item in items:
            if isinstance(item, dict):
                _walk(item)
        return devices

    @staticmethod
    def _parse_diskutil_plist_bytes(plist_bytes: bytes) -> Dict[str, Any]:
        """Parse `diskutil info -plist` XML/binary plist output."""
        if not plist_bytes:
            return {}
        try:
            data = plistlib.loads(plist_bytes)
            return {
                "mount_point": data.get("MountPoint") or "",
                "volume_name": data.get("VolumeName") or "",
                "media_name": data.get("MediaName") or "",
                "size_human": _fmt_size(str(data.get("TotalSize") or 0)),
                "file_system": data.get("FilesystemName") or data.get("FilesystemType") or "",
                "bootable": bool(data.get("Bootable", False)),
                "removable": bool(data.get("RemovableMedia", False) or data.get("Ejectable", False)),
            }
        except Exception as e:
            log.debug("diskutil plist parse failed: %s", e)
            return {}

    def _enrich_volumes_via_diskutil(self, devices: List[USBDevice], volumes_root: str = "/Volumes") -> None:
        """Enrich mounted /Volumes/* storage metadata via diskutil info -plist."""
        if not os.path.isdir(volumes_root):
            return
        for entry in sorted(os.listdir(volumes_root)):
            vpath = os.path.join(volumes_root, entry)
            if os.path.islink(vpath) or not os.path.isdir(vpath):
                continue
            try:
                res = subprocess.run(
                    ["diskutil", "info", "-plist", vpath],
                    capture_output=True,
                    timeout=6,
                )
                if res.returncode != 0 or not res.stdout:
                    continue
                info = self._parse_diskutil_plist_bytes(res.stdout)
                if not info.get("removable"):
                    continue
                for d in devices:
                    if d.device_type != "Storage" and d.device_class != "Mass Storage":
                        continue
                    already = bool(d.drive_letter and vpath in d.drive_letter)
                    name_hit = bool(info.get("media_name") and d.friendly_name and info["media_name"].lower() in d.friendly_name.lower())
                    if already or (not d.drive_letter and name_hit):
                        if not d.drive_letter:
                            d.drive_letter = vpath
                        if (not d.size or d.size == "Unknown") and info.get("size_human") != "Unknown":
                            d.size = info["size_human"]
                        if not d.file_system and info.get("file_system"):
                            d.file_system = info["file_system"]
                        if info.get("bootable"):
                            d.is_bootable = True
            except Exception as e:
                log.debug("diskutil enrichment failed on %s: %s", vpath, e)

    @staticmethod
    def _parse_unified_log_json(entries: List[Dict[str, Any]]) -> List[USBDevice]:
        """Parse macOS `log show --style json` USB entries into historical timeline devices."""
        by_key: Dict[str, USBDevice] = {}
        re_vp = re.compile(r"(?:idVendor|VID)[=:\s]+(?:0x)?([0-9a-fA-F]{4}).*?(?:idProduct|PID)[=:\s]+(?:0x)?([0-9a-fA-F]{4})", re.I)
        re_ser = re.compile(r"serial(?:Number)?[=:\s]+([A-Za-z0-9._-]+)", re.I)

        for item in entries:
            msg = str(item.get("eventMessage") or "")
            ts_raw = str(item.get("timestamp") or "")
            m_vp = re_vp.search(msg)
            if not m_vp:
                continue
            vid, pid = m_vp.group(1).lower(), m_vp.group(2).lower()
            m_s = re_ser.search(msg)
            serial = m_s.group(1) if m_s else f"mac-{vid}-{pid}"

            dt: Optional[datetime] = None
            if ts_raw:
                try:
                    # macOS unified log format: '2026-12-16 14:20:05.123456+0530'
                    ts_norm = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts_raw.strip())
                    dt = datetime.fromisoformat(ts_norm)
                    dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
                except ValueError:
                    dt = None

            is_remove = any(w in msg.lower() for w in ("terminate", "detach", "disconnect", "removed"))
            key = f"{vid}:{pid}:{serial}".lower()
            dev = by_key.get(key)
            if not dev:
                dev = USBDevice(
                    vendor_id=vid,
                    product_id=pid,
                    serial_number=serial,
                    friendly_name=f"USB Device ({vid}:{pid})",
                    first_connect=dt if not is_remove else None,
                    last_connect=dt if not is_remove else None,
                    last_removed=dt if is_remove else None,
                    properties={"timeline": []},
                )
                by_key[key] = dev

            if dt:
                ev_label = "REMOVAL (unified log)" if is_remove else "CONNECT (unified log)"
                dev.properties.setdefault("timeline", []).append({
                    "timestamp": dt.astimezone().strftime("%Y-%m-%d  %H:%M:%S"),
                    "timestamp_utc": dt.isoformat(),
                    "event": ev_label,
                    "source": "macOS Unified Log",
                })
                if is_remove:
                    if not dev.last_removed or dt > dev.last_removed:
                        dev.last_removed = dt
                else:
                    if not dev.first_connect or dt < dev.first_connect:
                        dev.first_connect = dt
                    if not dev.last_connect or dt > dev.last_connect:
                        dev.last_connect = dt

        return list(by_key.values())

    def _scan_unified_logs(self) -> List[USBDevice]:
        try:
            res = subprocess.run(
                [
                    "log", "show",
                    "--predicate", 'subsystem == "com.apple.usb" OR process == "kernel"',
                    "--last", "7d",
                    "--style", "json",
                ],
                capture_output=True,
                text=True,
                timeout=12,
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                if isinstance(data, list):
                    return self._parse_unified_log_json(data)
        except Exception as e:
            self._warn(f"MACOS_LOG_UNAVAILABLE: Unified log USB history skipped ({e}).")
        return []

    def scan(self) -> List[USBDevice]:
        """Enumerate live and historical USB devices on macOS."""
        self.collection_warnings = []
        live_devices: List[USBDevice] = []
        try:
            res = subprocess.run(
                ["system_profiler", "SPUSBDataType", "-json"],
                capture_output=True,
                text=True,
                timeout=12,
            )
            if res.returncode == 0 and res.stdout.strip():
                payload = json.loads(res.stdout)
                live_devices = self._parse_spusb_items(payload.get("SPUSBDataType", []))
        except Exception as e:
            self._warn(f"SPUSB_ERROR: system_profiler SPUSBDataType failed: {e}")

        self._enrich_volumes_via_diskutil(live_devices)
        hist_devices = self._scan_unified_logs()

        # Merge live + unified log history
        merged: Dict[str, USBDevice] = {}
        for d in live_devices + hist_devices:
            key = f"{d.vendor_id}:{d.product_id}:{d.serial_number}".lower()
            if key not in merged:
                merged[key] = d
            else:
                ex = merged[key]
                if d.first_connect and (not ex.first_connect or d.first_connect < ex.first_connect):
                    ex.first_connect = d.first_connect
                if d.last_connect and (not ex.last_connect or d.last_connect > ex.last_connect):
                    ex.last_connect = d.last_connect
                if d.last_removed and (not ex.last_removed or d.last_removed > ex.last_removed):
                    ex.last_removed = d.last_removed
                if d.properties.get("timeline"):
                    ex.properties.setdefault("timeline", []).extend(d.properties["timeline"])

        return list(merged.values())
