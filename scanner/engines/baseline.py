"""
AegisUSB Engines: Behavioral Baselines and Device Discovery.

Implements historic hardware tracking and multi-platform device discovery 
strategies (Windows Registry/WMI and Linux sysfs).
"""
import os
import json
import logging
import platform
import threading
import subprocess
import re
import glob
from datetime import datetime, timezone
from typing import List, Optional, Set, Dict, Tuple, Any
from ..core.device import USBDevice
from .win_artifacts import WindowsArtifactParser, parse_filetime_bytes
from .win_user_artifacts import WindowsUserArtifactAnalyzer

log = logging.getLogger("scanner")

# Windows FILETIME epoch (1601-01-01) to Unix epoch (1970-01-01) offset in seconds
_FILETIME_EPOCH_DIFF = 11644473600


def _filetime_to_datetime(filetime: int) -> Optional[datetime]:
    """Convert a Windows FILETIME (100ns ticks since 1601-01-01) to UTC datetime."""
    try:
        if not filetime or filetime <= 0:
            return None
        ts = (filetime / 10_000_000) - _FILETIME_EPOCH_DIFF
        if ts <= 0:
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None


def _fmt_size(size_str: str) -> str:
    try:
        if not size_str or size_str == "0" or size_str.lower() == "unknown":
            return "Unknown"
        clean = re.sub(r'[^\d.]', '', str(size_str))
        if not clean:
            return "Unknown"
        val = float(clean)
        if val <= 0:
            return "Unknown"
        units = ["B", "KB", "MB", "GB", "TB"]
        idx = 0
        while val >= 1024 and idx < len(units) - 1:
            val /= 1024
            idx += 1
        return f"{val:.1f} {units[idx]}"
    except Exception:
        return "Unknown"


class BehavioralBaseline:
    """
    Forensic Baseline Engine for tracking hardware history.

    Identifies anomalies by comparing current device connections against a
    persistent history of known serial numbers, vendors, and authorized
    connection time windows.
    """
    WORKING_HOURS = (6, 22)
    _JSON_FILE = os.path.join(os.path.expanduser("~"), ".scanner_baseline.json")

    def __init__(self, conn=None, db_lock=None, json_file: Optional[str] = None):
        self.conn, self.db_lock = conn, db_lock or threading.Lock()
        self._json_file = json_file or self._JSON_FILE
        self._known_vendors: Set[str] = set()
        self._known_serials: Set[str] = set()
        self._known_users: Set[str] = set()
        self._load_baseline()

    def _load_baseline(self):
        """Load known hardware history from local persistence."""
        try:
            if os.path.exists(self._json_file):
                with open(self._json_file, encoding="utf-8") as f:
                    raw = json.load(f)
                data = raw.get(platform.node(), {}) if isinstance(raw, dict) else {}
                for v in data.get("vendors", []):
                    self._known_vendors.add(str(v).lower().strip())
                for s in data.get("serials", []):
                    self._known_serials.add(str(s).upper().strip())
                for u in data.get("users", []):
                    self._known_users.add(str(u).lower().strip())
        except Exception as e:
            log.debug("Forensic Baseline: Persistence load failure: %s", e)

    def update(self, device: USBDevice):
        """Safely record new hardware into the persistent history."""
        with self.db_lock:
            modified = False
            serial = (device.serial_number or "UNKNOWN").upper().strip()
            if serial and serial != "UNKNOWN" and serial not in self._known_serials:
                self._known_serials.add(serial)
                modified = True

            v_name = (device.vendor_name or "").lower().strip()
            if v_name and v_name != "unknown" and v_name not in self._known_vendors:
                self._known_vendors.add(v_name)
                modified = True

            if modified:
                self._save_history()

    def _save_history(self):
        """Persist updated history into the local baseline file without clobbering other hosts."""
        try:
            parent = os.path.dirname(self._json_file)
            if parent:
                os.makedirs(parent, exist_ok=True)
            all_data: Dict[str, Any] = {}
            if os.path.exists(self._json_file):
                try:
                    with open(self._json_file, "r", encoding="utf-8") as f:
                        existing = json.load(f)
                        if isinstance(existing, dict):
                            all_data = existing
                except Exception:
                    all_data = {}

            all_data[platform.node()] = {
                "vendors": sorted(self._known_vendors),
                "serials": sorted(self._known_serials),
                "users": sorted(self._known_users),
                "last_updated": datetime.now(timezone.utc).isoformat(),
            }
            with open(self._json_file, "w", encoding="utf-8") as f:
                json.dump(all_data, f, indent=2)
        except Exception as e:
            log.debug("Failed to save baseline history: %s", e)

    SYSTEM_WHITELIST = {
        "(Standard USB Host Controller)", "Microsoft", "Realtek", "Standard system devices",
        "Intel", "AMD", "Standard Hubs", "USB Composite Device", "(Standard USB Hubs)"
    }

    def process(self, device: USBDevice) -> None:
        """Unified Processor Interface: Perform high-fidelity anomaly discovery."""
        now = device.last_connect or datetime.now()
        v_name = (device.vendor_name or "").strip()

        # 1. Forensic Integrity Check (Whitelisted Noise Reduction)
        if v_name in self.SYSTEM_WHITELIST:
            return

        # 2. Immutable Hardware Signature Check (VID:PID)
        try:
            hw_sig = f"{device.vendor_id}:{device.product_id}".lower()
            serial_norm = (device.serial_number or "").upper().strip()
            if hw_sig != "0000:0000":
                with self.db_lock:
                    known_serials = set(self._known_serials)
                    known_vendors = set(self._known_vendors)

                # Check if this specific serial number is new (normalize case to match update())
                new_serial = bool(known_serials) and bool(serial_norm) and serial_norm not in known_serials
                # Check if this entire BRAND is new to this machine
                new_vendor = bool(v_name) and bool(known_vendors) and v_name.lower() not in known_vendors

                if new_serial:
                    label = f"{v_name} ({hw_sig})" if v_name else hw_sig
                    device.anomaly_alerts.append(f"NEW_HARDWARE: '{label}' is new to this system")
                    if new_vendor:
                        device.anomaly_alerts.append(f"NEW_VENDOR_ORIGIN: Brand '{v_name}' has no history on this host")

            # 3. Forensic Timeline Check (use local hour if timezone-aware UTC)
            local_dt = now.astimezone() if now.tzinfo is not None else now
            if not (self.WORKING_HOURS[0] <= local_dt.hour < self.WORKING_HOURS[1]):
                device.anomaly_alerts.append(f"UNAUTHORIZED_TIME: connected at {local_dt.strftime('%H:%M')}")
        except Exception as e:
            log.error("Baseline Process failure on %s: %s", device.serial_number, e)


class WindowsDiscovery:
    """
    Hardware discovery engine for Windows systems.

    Uses a multi-layered approach involving the Windows Registry, WMI, and
    CIM instances to reconstruct both historic and live USB hardware state.
    """
    REG_PATHS = {
        "usbstor": r"SYSTEM\CurrentControlSet\Enum\USBSTOR",
        "usb": r"SYSTEM\CurrentControlSet\Enum\USB",
        "hid": r"SYSTEM\CurrentControlSet\Enum\HID",
        "mounted": r"SYSTEM\MountedDevices",
    }

    CLASS_MAP = {
        "{4d36e96b-e325-11ce-bfc1-08002be10318}": "Keyboard",
        "{4d36e96f-e325-11ce-bfc1-08002be10318}": "Mice",
        "{36fc9e60-c465-11cf-8056-444553540000}": "USB Device",
        "{4d36e972-e325-11ce-bfc1-08002be10318}": "Network Adapter",
        "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}": "HID Device",
    }

    MICROCONTROLLER_VIDS = {
        "239a",  # Adafruit
        "2e8a",  # Raspberry Pi (RP2040/Pico)
        "2341",  # Arduino
        "1b4f",  # SparkFun
        "16c0",  # Teensy / VOTI
        "303a",  # Espressif
        "1a86",  # QinHeng (CH340 / BadUSB clones)
        "04d9",  # Holtek (BadUSB)
        "10c4",  # Silicon Labs CP210x
        "0403",  # FTDI
        "03eb",  # Atmel / Microchip DFU
    }

    _NULL_CONTAINER_ID = "{00000000-0000-0000-0000-000000000000}"
    _DEVPROP_TIME_SUBKEY = r"Properties\{83da6326-97a6-4088-9453-a1923f573b29}"

    def __init__(self):
        self.collection_warnings: List[str] = []

    def _warn(self, msg: str) -> None:
        if msg and msg not in self.collection_warnings:
            self.collection_warnings.append(msg)

    def _read_device_property_timestamps(self, s_key, props: Dict[str, Any]) -> None:
        """
        Read Windows 8/10/11 PnP timestamps (0064=FirstInstall, 0066=LastArrival, 0067=LastRemoval)
        from Properties\\{83da6326-97a6-4088-9453-a1923f573b29}. Requires SYSTEM on live hives.
        """
        import winreg
        mapping = {
            "0064": "reg_first_install",
            "0066": "reg_last_arrival",
            "0067": "reg_last_removal",
        }
        try:
            with winreg.OpenKey(s_key, self._DEVPROP_TIME_SUBKEY) as p_key:
                for sub_id, prop_key in mapping.items():
                    try:
                        with winreg.OpenKey(p_key, sub_id) as val_key:
                            raw_val, _ = winreg.QueryValueEx(val_key, "")
                            if isinstance(raw_val, bytes):
                                dt = parse_filetime_bytes(raw_val)
                                if dt:
                                    props[prop_key] = dt
                    except FileNotFoundError:
                        continue
                    except PermissionError:
                        self._warn(
                            "ACCESS_DENIED: Registry Properties\\{83da6326-...} requires SYSTEM "
                            "privileges for 0064/0066/0067 arrival/removal dates."
                        )
                        return
        except FileNotFoundError:
            pass
        except PermissionError:
            self._warn(
                "ACCESS_DENIED: Registry Properties\\{83da6326-...} requires SYSTEM "
                "privileges for 0064/0066/0067 arrival/removal dates."
            )
        except Exception as e:
            log.debug("Device property timestamp read skipped: %s", e)

    @staticmethod
    def _clean_serial(raw_serial: str) -> str:
        """
        Normalize a Windows PnP instance/serial key without colliding instance IDs.
        Windows-generated port instance IDs look like '7&1a2b3c4d&0&0000';
        hardware serials look like '4C5300012345&0'.
        """
        s = (raw_serial or "").strip()
        if not s:
            return "UNKNOWN"
        parts = s.split("&")
        if len(parts) > 1 and parts[0].isdigit() and len(parts[0]) <= 2:
            # Keep the full instance ID (stripping only trailing interface '&0000' if 4+ parts)
            return "&".join(parts[:3]) if len(parts) >= 3 else s
        return parts[0]

    @staticmethod
    def _infer_device_type(device_class: Optional[str]) -> Optional[str]:
        if not device_class:
            return None
        dc = device_class.lower()
        if "storage" in dc:
            return "Storage"
        if "network" in dc:
            return "Network Adapter"
        if dc in ("keyboard", "mice", "hid device"):
            return "HID"
        if "hub" in dc:
            return "Hub"
        return device_class

    def scan(self) -> List[USBDevice]:
        """
        Orchestrate a comprehensive USB hardware scan on Windows.

        Merges Registry, WMI, setupapi.dev.log, Windows Event Logs, and
        Recent LNK artifacts for an authentic forensic picture.
        """
        self.collection_warnings = []
        devices: List[USBDevice] = []
        try:
            import winreg
            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as reg:
                devices.extend(self._scan_usbstor(reg))
                devices.extend(self._scan_usb(reg))
                devices.extend(self._scan_hid(reg))

                self._enrich_usb_info(reg, devices)
                self._add_mount_info(reg, devices)
                self._add_timestamps(devices)
        except PermissionError:
            self._warn("ACCESS_DENIED: HKLM Registry enumeration requires Administrator privileges.")
        except Exception as e:
            log.warning("Windows scan limited: %s", e)
            self._warn(f"REGISTRY_LIMITED: {e}")

        wmi_devices = self._scan_with_wmi()
        all_devices = devices + wmi_devices
        self._correlate_compound_badusb(all_devices)
        merged = self._merge_devices(devices, wmi_devices)
        for d in merged:
            if (d.vendor_id or "").lower() in self.MICROCONTROLLER_VIDS:
                d.properties["microcontroller_vid"] = True
                if not d.device_type or d.device_type in ("USB Device", "USB Composite"):
                    d.device_type = "Microcontroller"
            if not d.device_type and d.device_class:
                d.device_type = self._infer_device_type(d.device_class)
        user_analyzer = WindowsUserArtifactAnalyzer()
        user_analyzer.enrich_devices(merged)
        for w in user_analyzer.collection_warnings:
            self._warn(w)

        artifact_parser = WindowsArtifactParser()
        artifact_parser.enrich_devices(merged)
        for w in artifact_parser.collection_warnings:
            self._warn(w)
        return merged

    def _scan_hid(self, reg) -> List[USBDevice]:
        import winreg
        devices = []
        try:
            with winreg.OpenKey(reg, self.REG_PATHS["hid"]) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    vid_pid = winreg.EnumKey(key, i)
                    if "VID_" not in vid_pid and "PID_" not in vid_pid:
                        continue
                    with winreg.OpenKey(key, vid_pid) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            with winreg.OpenKey(vp_key, serial) as s_key:
                                friendly = self._get_reg_safe(s_key, "FriendlyName")
                                mfr = self._get_reg_safe(s_key, "Mfg")
                                desc = self._get_reg_safe(s_key, "DeviceDesc")
                                guid = self._get_reg_safe(s_key, "ClassGUID")
                                container_id = self._get_reg_safe(s_key, "ContainerID").lower()
                                last_write = _filetime_to_datetime(winreg.QueryInfoKey(s_key)[2])
                                dev_class = self.CLASS_MAP.get(guid.lower(), "HID Device")
                                name = friendly if friendly != "Unknown" else (desc if desc != "Unknown" else "HID Device")
                                props: Dict[str, Any] = {}
                                if container_id not in ("unknown", "", self._NULL_CONTAINER_ID):
                                    props["container_id"] = container_id
                                self._read_device_property_timestamps(s_key, props)
                                devices.append(USBDevice(
                                    vendor_id=self._parse_pnp(vid_pid, "VID"),
                                    product_id=self._parse_pnp(vid_pid, "PID"),
                                    serial_number=self._clean_serial(serial),
                                    friendly_name=name,
                                    vendor_name=None if mfr == "Unknown" else mfr,
                                    product_description=None if desc == "Unknown" else desc,
                                    device_class=dev_class,
                                    device_type=self._infer_device_type(dev_class),
                                    last_connect=last_write,
                                    properties=props,
                                ))
        except Exception as e:
            log.debug("HID registry scan incomplete: %s", e)
        return devices

    def _scan_usb(self, reg) -> List[USBDevice]:
        import winreg
        devices = []
        try:
            with winreg.OpenKey(reg, self.REG_PATHS["usb"]) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    vid_pid = winreg.EnumKey(key, i)
                    if "VID_" not in vid_pid and "PID_" not in vid_pid:
                        continue
                    with winreg.OpenKey(key, vid_pid) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            with winreg.OpenKey(vp_key, serial) as s_key:
                                friendly = self._get_reg_safe(s_key, "FriendlyName")
                                mfr = self._get_reg_safe(s_key, "Mfg")
                                desc = self._get_reg_safe(s_key, "DeviceDesc")
                                guid = self._get_reg_safe(s_key, "ClassGUID")
                                service = self._get_reg_safe(s_key, "Service")
                                parent_prefix = self._get_reg_safe(s_key, "ParentIdPrefix")
                                container_id = self._get_reg_safe(s_key, "ContainerID").lower()
                                last_write = _filetime_to_datetime(winreg.QueryInfoKey(s_key)[2])
                                svc_lo = service.lower() if service != "Unknown" else ""
                                desc_lo = desc.lower() if desc != "Unknown" else ""
                                if svc_lo in ("usbhub", "usbhub3", "usbehci", "usbxhci", "usbuhci", "usbohci") or "hub" in desc_lo:
                                    dev_class = "USB Hub"
                                elif svc_lo == "hidusb" or "input device" in desc_lo:
                                    dev_class = "HID Device"
                                elif svc_lo in ("usbstor", "uaspstor"):
                                    dev_class = "Mass Storage"
                                elif svc_lo == "usbccgp" or "composite" in desc_lo:
                                    dev_class = "USB Composite"
                                else:
                                    dev_class = self.CLASS_MAP.get(guid.lower())
                                name = friendly if friendly != "Unknown" else (desc if desc != "Unknown" else "USB Device")
                                props: Dict[str, Any] = {}
                                if parent_prefix != "Unknown":
                                    props["parent_id_prefix"] = parent_prefix
                                if container_id not in ("unknown", "", self._NULL_CONTAINER_ID):
                                    props["container_id"] = container_id
                                self._read_device_property_timestamps(s_key, props)
                                devices.append(USBDevice(
                                    vendor_id=self._parse_pnp(vid_pid, "VID"),
                                    product_id=self._parse_pnp(vid_pid, "PID"),
                                    serial_number=self._clean_serial(serial),
                                    friendly_name=name,
                                    vendor_name=None if mfr == "Unknown" else mfr,
                                    product_description=None if desc == "Unknown" else desc,
                                    device_class=dev_class,
                                    device_type=self._infer_device_type(dev_class),
                                    last_connect=last_write,
                                    properties=props,
                                ))
        except Exception as e:
            log.debug("USB registry scan incomplete: %s", e)
        return devices

    def _scan_usbstor(self, reg) -> List[USBDevice]:
        import winreg
        devices = []
        try:
            with winreg.OpenKey(reg, self.REG_PATHS["usbstor"]) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    vp = winreg.EnumKey(key, i)
                    ven_name = self._parse_vp(vp, "vid")
                    prod_name = self._parse_vp(vp, "pid")
                    with winreg.OpenKey(key, vp) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            with winreg.OpenKey(vp_key, serial) as s_key:
                                friendly = self._get_reg_safe(s_key, "FriendlyName")
                                container_id = self._get_reg_safe(s_key, "ContainerID").lower()
                                last_write = _filetime_to_datetime(winreg.QueryInfoKey(s_key)[2])
                                fallback_name = f"{ven_name} {prod_name}".strip()
                                name = friendly if friendly != "Unknown" else (fallback_name or "USB Mass Storage")
                                props: Dict[str, Any] = {}
                                if container_id not in ("unknown", "", self._NULL_CONTAINER_ID):
                                    props["container_id"] = container_id
                                self._read_device_property_timestamps(s_key, props)
                                devices.append(USBDevice(
                                    vendor_id="0000",
                                    product_id="0000",
                                    serial_number=self._clean_serial(serial),
                                    friendly_name=name,
                                    vendor_name=None if ven_name in ("0000", "Unknown", "") else ven_name,
                                    product_description=None if prod_name in ("0000", "Unknown", "") else prod_name,
                                    device_class="Mass Storage",
                                    device_type="Storage",
                                    last_connect=last_write,
                                    properties=props,
                                ))
        except Exception as e:
            log.debug("USBSTOR registry scan incomplete: %s", e)
        return devices

    def _parse_wmi_disk_records(self, data: Any) -> List[USBDevice]:
        """Convert WMI/CIM USB disk + partition + logical drive payloads to USBDevice records."""
        if not data:
            return []
        if not isinstance(data, list):
            data = [data]
        devices: List[USBDevice] = []
        for item in data:
            pnp = item.get("PNPDeviceID", "")
            drives = item.get("DriveLetters") or []
            if isinstance(drives, str):
                drives = [drives]
            drive_str = ", ".join(sorted({str(d).strip() for d in drives if d})) or None
            props: Dict[str, Any] = {}
            if pnp:
                props["pnp_device_id"] = pnp
            props["is_live"] = True
            devices.append(USBDevice(
                vendor_id=self._parse_pnp(pnp, "VID"),
                product_id=self._parse_pnp(pnp, "PID"),
                serial_number=self._clean_serial(item.get("SerialNumber") or ""),
                friendly_name=item.get("Model") or "USB Disk Drive",
                size=_fmt_size(str(item.get("Size", ""))),
                drive_letter=drive_str,
                is_bootable=bool(item.get("Bootable", False)),
                device_class="Mass Storage",
                device_type="Storage",
                properties=props,
            ))
        return devices

    def _scan_with_wmi(self) -> List[USBDevice]:
        try:
            ps = (
                '$disks = Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq "USB" }; '
                '$out = foreach ($d in $disks) { '
                '  $parts = Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition; '
                '  $boot = [bool]($parts | Where-Object { $_.Bootable -eq $true }); '
                '  $letters = @(); '
                '  foreach ($p in $parts) { '
                '    $lds = Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk; '
                '    foreach ($l in $lds) { if ($l.DeviceID) { $letters += $l.DeviceID } } '
                '  }; '
                '  [PSCustomObject]@{ Model=$d.Model; SerialNumber=$d.SerialNumber; Size=$d.Size; '
                '    PNPDeviceID=$d.PNPDeviceID; Bootable=$boot; DriveLetters=$letters } '
                '}; '
                '$out | ConvertTo-Json -Depth 3'
            )
            res = subprocess.run(["powershell", "-Command", ps], capture_output=True, text=True, timeout=12)
            if res.returncode == 0 and res.stdout.strip():
                return self._parse_wmi_disk_records(json.loads(res.stdout))
        except Exception as e:
            log.debug("WMI disk enumeration failed: %s", e)
        return []

    def _correlate_compound_badusb(self, devices: List[USBDevice]) -> None:
        """
        Detect compound BadUSB hardware (e.g. Bash Bunny / Flipper / O.MG) where a single
        physical device (same ContainerID) exposes both HID/Keyboard and Mass Storage.
        """
        by_container: Dict[str, List[USBDevice]] = {}
        for d in devices:
            cid = (d.properties or {}).get("container_id", "").lower()
            if cid and cid != self._NULL_CONTAINER_ID:
                by_container.setdefault(cid, []).append(d)

        for cid, group in by_container.items():
            has_hid = any(
                (d.device_class in ("Keyboard", "Mice", "HID Device") or d.device_type == "HID")
                for d in group
            )
            has_storage = any(
                (d.device_class == "Mass Storage" or d.device_type == "Storage" or bool(d.drive_letter))
                for d in group
            )
            if has_hid and has_storage:
                classes = sorted({d.device_class or d.device_type or "Unknown" for d in group})
                msg = (
                    f"COMPOUND_HID_STORAGE: Hardware container {cid} exposes both "
                    f"HID and Mass Storage ({', '.join(classes)})"
                )
                drives = ", ".join(sorted({d.drive_letter for d in group if d.drive_letter}))
                for d in group:
                    d.properties["badusb_alert"] = msg
                    d.properties["compound_classes"] = classes
                    if drives and not d.drive_letter:
                        d.drive_letter = drives
                    if msg not in d.spoof_alerts:
                        d.spoof_alerts.append(msg)

    def _scan_recent_lnk_artifacts(self, devices: List[USBDevice], recent_dir: Optional[str] = None) -> None:
        """Correlate Windows Recent .lnk files targeting USB drive letters."""
        if recent_dir is None:
            appdata = os.environ.get("APPDATA")
            if not appdata:
                return
            recent_dir = os.path.join(appdata, "Microsoft", "Windows", "Recent")
        if not os.path.isdir(recent_dir):
            return

        drive_to_devs: Dict[str, List[USBDevice]] = {}
        for d in devices:
            if not d.drive_letter:
                continue
            for dl in d.drive_letter.split(","):
                dl_clean = dl.strip().rstrip("\\").upper()
                if dl_clean and dl_clean != "C:":
                    drive_to_devs.setdefault(dl_clean, []).append(d)

        if not drive_to_devs:
            return

        try:
            lnk_paths = sorted(
                (
                    os.path.join(recent_dir, f)
                    for f in os.listdir(recent_dir)
                    if f.lower().endswith(".lnk")
                ),
                key=lambda p: os.path.getmtime(p),
                reverse=True,
            )[:300]

            for lpath in lnk_paths:
                try:
                    with open(lpath, "rb") as fh:
                        raw = fh.read(16384)
                    text = f"{raw.decode('latin-1', errors='ignore')}\n{raw.decode('utf-16le', errors='ignore')}"
                    for drive_prefix, targets in drive_to_devs.items():
                        pattern = re.compile(rf"{re.escape(drive_prefix)}\\[^\x00-\x1f\"<>|]+", re.IGNORECASE)
                        m = pattern.search(text)
                        if m:
                            entry = f"{os.path.basename(lpath)} -> {m.group(0)[:120]}"
                            for d in targets:
                                recent = d.properties.setdefault("recent_files", [])
                                if entry not in recent and len(recent) < 10:
                                    recent.append(entry)
                except OSError:
                    continue
        except Exception as e:
            log.debug("Recent LNK correlation skipped: %s", e)

    def _enrich_usb_info(self, reg, devices):
        import winreg
        try:
            with winreg.OpenKey(reg, self.REG_PATHS["usb"]) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    vp_str = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, vp_str) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            clean_s = self._clean_serial(serial).upper()
                            with winreg.OpenKey(vp_key, serial) as s_key:
                                parent_prefix = self._get_reg_safe(s_key, "ParentIdPrefix").upper()
                                mfr = self._get_reg_safe(s_key, "Mfg")
                                desc = self._get_reg_safe(s_key, "DeviceDesc")
                                last_write = _filetime_to_datetime(winreg.QueryInfoKey(s_key)[2])
                                for d in devices:
                                    d_serial = (d.serial_number or "").upper().strip()
                                    matched = (d_serial == clean_s) or (
                                        parent_prefix != "UNKNOWN" and d_serial.startswith(parent_prefix)
                                    )
                                    if matched:
                                        if d.vendor_id == "0000":
                                            d.vendor_id = self._parse_pnp(vp_str, "VID")
                                        if d.product_id == "0000":
                                            d.product_id = self._parse_pnp(vp_str, "PID")
                                        if (not d.vendor_name or d.vendor_name == "Unknown") and mfr != "Unknown":
                                            d.vendor_name = mfr
                                        if (not d.product_description or d.product_description == "Unknown") and desc != "Unknown":
                                            d.product_description = desc
                                        if last_write and (not d.last_connect or last_write > d.last_connect):
                                            d.last_connect = last_write
        except Exception as e:
            log.debug("USB enrichment pass failed: %s", e)

    def _add_mount_info(self, reg, devices):
        import winreg
        try:
            drive_map: Dict[str, List[str]] = {}
            with winreg.OpenKey(reg, self.REG_PATHS["mounted"]) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    name, val, _ = winreg.EnumValue(key, i)
                    if "\\DosDevices\\" in name and isinstance(val, bytes):
                        dl = name.replace("\\DosDevices\\", "")
                        vstr = val.decode("utf-16le", errors="ignore").lower()
                        for d in devices:
                            if d.device_class != "Mass Storage" and d.device_type != "Storage":
                                continue
                            s_lo = (d.serial_number or "").lower().strip()
                            # Guard against short/generic serial collisions
                            if len(s_lo) < 4:
                                continue
                            if re.search(rf"(?:^|[#&\\]){re.escape(s_lo)}(?:[#&\\]|$)", vstr):
                                drive_map.setdefault(d.serial_number, [])
                                if dl not in drive_map[d.serial_number]:
                                    drive_map[d.serial_number].append(dl)

            for d in devices:
                letters = drive_map.get(d.serial_number)
                if letters:
                    d.drive_letter = ", ".join(sorted(letters))
        except Exception as e:
            log.debug("Mount point resolution failed: %s", e)

    def _add_timestamps(self, devices):
        """Ensure timeline fields are normalized when registry LastWrite times were recovered."""
        for d in devices:
            if d.last_connect and not d.first_connect:
                d.first_connect = d.last_connect

    def _get_reg_safe(self, key, val_name):
        import winreg
        try:
            val, _ = winreg.QueryValueEx(key, val_name)
            if isinstance(val, str) and ";" in val:
                return val.split(";")[-1].strip()
            return val
        except Exception as e:
            log.debug("Registry value read failed for '%s': %s", val_name, e)
            return "Unknown"

    def _parse_vp(self, s, key):
        if key == "vid":
            m = re.search(r"Ven_([^_&]+)", s)
        else:
            m = re.search(r"Prod_([^_&]+)", s)
        return m.group(1)[:32].strip() if m else "Unknown"

    def _parse_pnp(self, s, key):
        m = re.search(rf"{key}_([0-9A-F]{{4}})", s, re.I)
        return m.group(1).lower() if m else "0000"

    def _merge_devices(self, reg_devs, wmi_devs):
        """Intelligently merge devices from multiple sources by Serial Number."""
        unique: Dict[str, USBDevice] = {}

        for d in reg_devs + wmi_devs:
            s = self._clean_serial(d.serial_number).upper()
            if not s or s == "UNKNOWN":
                continue

            if s not in unique:
                unique[s] = d
            else:
                existing = unique[s]
                if existing.vendor_id == "0000" and d.vendor_id != "0000":
                    existing.vendor_id = d.vendor_id
                if existing.product_id == "0000" and d.product_id != "0000":
                    existing.product_id = d.product_id

                if (not existing.friendly_name or "Unknown" in existing.friendly_name) and d.friendly_name:
                    existing.friendly_name = d.friendly_name
                if (not existing.vendor_name or "Unknown" in existing.vendor_name) and d.vendor_name:
                    existing.vendor_name = d.vendor_name
                if (not existing.product_description or "Unknown" in existing.product_description) and d.product_description:
                    existing.product_description = d.product_description

                if not existing.device_class and d.device_class:
                    existing.device_class = d.device_class
                if not existing.device_type and d.device_type:
                    existing.device_type = d.device_type
                if d.drive_letter:
                    existing.drive_letter = d.drive_letter
                if d.is_bootable:
                    existing.is_bootable = True
                if d.size and d.size != "Unknown":
                    existing.size = d.size
                if d.device_path:
                    existing.device_path = d.device_path
                if d.last_connect and (not existing.last_connect or d.last_connect > existing.last_connect):
                    existing.last_connect = d.last_connect
                if d.first_connect and (not existing.first_connect or d.first_connect < existing.first_connect):
                    existing.first_connect = d.first_connect
                if d.spoof_alerts:
                    for sa in d.spoof_alerts:
                        if sa not in existing.spoof_alerts:
                            existing.spoof_alerts.append(sa)
                if d.properties:
                    existing.properties.update(d.properties)

        return list(unique.values())

class LinuxDiscovery:
    """
    Hardware discovery engine for Linux systems.

    Combines live sysfs (/sys/bus/usb/devices), block/mount-point resolution
    (lsblk + /sys/block + /proc/mounts), kernel USB logs (journalctl/kern.log/syslog),
    and desktop recent-file history (recently-used.xbel).
    """

    MICROCONTROLLER_VIDS = WindowsDiscovery.MICROCONTROLLER_VIDS

    _LOG_PATHS = ("/var/log/kern.log", "/var/log/syslog", "/var/log/messages")

    _RE_USB_FOUND = re.compile(
        r"usb\s+([\d.-]+):\s+New USB device found,\s+idVendor=([0-9a-fA-F]{4}),\s+idProduct=([0-9a-fA-F]{4})"
    )
    _RE_USB_FIELD = re.compile(
        r"usb\s+([\d.-]+):\s+(Product|Manufacturer|SerialNumber):\s+(.+)$"
    )
    _RE_USB_DISCONNECT = re.compile(r"usb\s+([\d.-]+):\s+USB disconnect")

    def scan(self) -> List[USBDevice]:
        """Enumerate live and historic USB devices on Linux."""
        live_devices = self._scan_sysfs()
        self._resolve_mounts(live_devices)
        self._scan_recently_used(live_devices)

        historic_devices = self._scan_kernel_logs()
        merged = self._merge_linux_devices(live_devices, historic_devices)
        return merged

    def _scan_sysfs(self, sysfs_root: str = "/sys/bus/usb/devices") -> List[USBDevice]:
        devices: List[USBDevice] = []
        for path in sorted(glob.glob(f"{sysfs_root}/[0-9]*-*")):
            dev_node = os.path.basename(path)
            if ":" in dev_node:
                continue  # skip interface sub-nodes; inspected below
            try:
                vid = self._read(f"{path}/idVendor", "0000").lower()
                pid = self._read(f"{path}/idProduct", "0000").lower()
                if vid == "0000" and pid == "0000":
                    continue
                serial = self._read(f"{path}/serial", "")
                mfr = self._read(f"{path}/manufacturer", "")
                prod = self._read(f"{path}/product", "")
                bcd = self._read(f"{path}/bcdDevice", "")
                dev_cls_hex = self._read(f"{path}/bDeviceClass", "").lower()

                # Inspect interface children for accurate device classification & BadUSB detection
                iface_classes: Set[str] = set()
                has_net_iface = False
                has_hid = False
                has_kbd = False
                has_mouse = False
                has_storage = False

                for ipath in glob.glob(f"{path}/{dev_node}:*"):
                    icls = self._read(f"{ipath}/bInterfaceClass", "").lower()
                    iproto = self._read(f"{ipath}/bInterfaceProtocol", "").lower()
                    if icls:
                        iface_classes.add(icls)
                    if icls == "03":
                        has_hid = True
                        if iproto == "01":
                            has_kbd = True
                        elif iproto == "02":
                            has_mouse = True
                    elif icls == "08":
                        has_storage = True
                    if os.path.isdir(f"{ipath}/net"):
                        has_net_iface = True

                if has_net_iface or "02" in iface_classes or "0a" in iface_classes:
                    if has_net_iface:
                        dev_class, dev_type = "Network Adapter", "Network Adapter"
                    elif has_storage:
                        dev_class, dev_type = "Mass Storage", "Storage"
                    elif has_hid:
                        dev_class = "Keyboard" if has_kbd else ("Mice" if has_mouse else "HID Device")
                        dev_type = "HID"
                    else:
                        dev_class, dev_type = "USB Device", "USB Device"
                elif has_storage:
                    dev_class, dev_type = "Mass Storage", "Storage"
                elif has_hid:
                    dev_class = "Keyboard" if has_kbd else ("Mice" if has_mouse else "HID Device")
                    dev_type = "HID"
                elif dev_cls_hex == "09" or "09" in iface_classes:
                    dev_class, dev_type = "USB Hub", "Hub"
                else:
                    dev_class, dev_type = "USB Device", "USB Device"

                props: Dict[str, Any] = {"sysfs_node": dev_node, "is_live": True}
                if vid in self.MICROCONTROLLER_VIDS:
                    props["microcontroller_vid"] = True
                    if dev_type == "USB Device":
                        dev_type = "Microcontroller"

                spoof_alerts: List[str] = []
                if has_hid and has_storage:
                    classes = sorted(
                        c for c, flag in (("HID", has_hid), ("Mass Storage", has_storage)) if flag
                    )
                    msg = f"COMPOUND_HID_STORAGE: sysfs node {dev_node} exposes both HID and Mass Storage"
                    props["badusb_alert"] = msg
                    props["compound_classes"] = classes
                    spoof_alerts.append(msg)

                connect_dt: Optional[datetime] = None
                try:
                    st = os.stat(f"{path}/idVendor")
                    connect_dt = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                except OSError:
                    pass

                devices.append(USBDevice(
                    vendor_id=vid,
                    product_id=pid,
                    serial_number=serial or f"sysfs-{dev_node}",
                    friendly_name=f"{mfr} {prod}".strip() or "USB Device",
                    vendor_name=mfr or None,
                    product_description=prod or None,
                    first_connect=connect_dt,
                    last_connect=connect_dt,
                    version=bcd or None,
                    device_class=dev_class,
                    device_type=dev_type,
                    device_path=path,
                    properties=props,
                    spoof_alerts=spoof_alerts,
                ))
            except Exception as e:
                log.debug("Linux USB sysfs read failed for %s: %s", path, e)
        return devices

    def _resolve_mounts(self, devices: List[USBDevice]) -> None:
        """Resolve mount points, filesystem types, and sizes for Linux USB storage."""
        if not devices:
            return
        try:
            res = subprocess.run(
                [
                    "lsblk", "-J", "-b", "-o",
                    "NAME,MOUNTPOINT,MOUNTPOINTS,SIZE,FSTYPE,TRAN,SERIAL,MODEL,RM,PARTFLAGS",
                ],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if res.returncode == 0 and res.stdout.strip():
                self._apply_lsblk_json(json.loads(res.stdout), devices)
        except Exception as e:
            log.debug("lsblk enumeration skipped: %s", e)

        # Fallback / supplement using /sys/block + /proc/mounts
        self._resolve_sys_block_mounts(devices)

    def _apply_lsblk_json(self, data: Dict[str, Any], devices: List[USBDevice]) -> None:
        """Match lsblk JSON blockdevices to USBDevice records."""
        for blk in data.get("blockdevices", []):
            if (blk.get("tran") or "").lower() != "usb":
                continue
            blk_serial = (blk.get("serial") or "").strip().lower()
            blk_model = (blk.get("model") or "").strip().lower()
            blk_size = _fmt_size(str(blk.get("size", "")))

            mounts: List[str] = []
            fstypes: List[str] = []
            bootable = False

            def _collect(node: Dict[str, Any]):
                nonlocal bootable
                mp = node.get("mountpoint")
                if mp:
                    mounts.append(mp)
                for m in node.get("mountpoints") or []:
                    if m and m not in mounts:
                        mounts.append(m)
                fs = node.get("fstype")
                if fs and fs not in fstypes:
                    fstypes.append(fs)
                pflags = str(node.get("partflags") or "").lower()
                if "0x80" in pflags or "boot" in pflags:
                    bootable = True
                for ch in node.get("children") or []:
                    _collect(ch)

            _collect(blk)

            for d in devices:
                d_ser = (d.serial_number or "").strip().lower()
                d_name = (d.friendly_name or "").strip().lower()
                serial_match = blk_serial and d_ser and (blk_serial == d_ser or blk_serial in d_ser or d_ser in blk_serial)
                model_match = blk_model and d_name and blk_model in d_name and d.device_type == "Storage"
                if serial_match or model_match:
                    if mounts:
                        existing_mps = [p.strip() for p in (d.drive_letter or "").split(",") if p.strip()]
                        for m in mounts:
                            if m not in existing_mps:
                                existing_mps.append(m)
                        d.drive_letter = ", ".join(existing_mps)
                    if blk_size != "Unknown":
                        d.size = blk_size
                    if fstypes:
                        d.file_system = ", ".join(fstypes)
                    if bootable:
                        d.is_bootable = True

    def _resolve_sys_block_mounts(self, devices: List[USBDevice]) -> None:
        """Correlate /sys/block/* USB parents with /proc/mounts."""
        if not os.path.exists("/proc/mounts"):
            return
        proc_mounts: Dict[str, Tuple[str, str]] = {}
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 3 and parts[0].startswith("/dev/"):
                        dev_name = os.path.basename(parts[0])
                        mp = parts[1].replace("\\040", " ")
                        fstype = parts[2]
                        proc_mounts[dev_name] = (mp, fstype)
        except OSError:
            return

        for sys_blk in glob.glob("/sys/block/sd*"):
            try:
                real_dev = os.path.realpath(f"{sys_blk}/device")
                blk_name = os.path.basename(sys_blk)
                for d in devices:
                    if not d.device_path:
                        continue
                    real_usb = os.path.realpath(d.device_path)
                    if real_dev.startswith(real_usb + "/"):
                        if not d.size or d.size == "Unknown":
                            sectors = self._read(f"{sys_blk}/size", "0")
                            if sectors.isdigit() and int(sectors) > 0:
                                d.size = _fmt_size(str(int(sectors) * 512))
                        mps: List[str] = [p.strip() for p in (d.drive_letter or "").split(",") if p.strip()]
                        for dev_k, (mp, fs) in proc_mounts.items():
                            if dev_k == blk_name or dev_k.startswith(blk_name):
                                if mp not in mps:
                                    mps.append(mp)
                                if not d.file_system:
                                    d.file_system = fs
                        if mps:
                            d.drive_letter = ", ".join(mps)
            except OSError:
                continue

    def _scan_kernel_logs(self) -> List[USBDevice]:
        """Recover historical USB connection/removal events from journalctl or kernel logs."""
        lines: List[str] = []
        try:
            res = subprocess.run(
                ["journalctl", "-k", "-o", "short-iso", "-n", "2000", "--no-pager"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if res.returncode == 0 and res.stdout:
                lines = res.stdout.splitlines()
        except Exception:
            pass

        if not lines:
            for lpath in self._LOG_PATHS:
                if os.path.exists(lpath):
                    try:
                        with open(lpath, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()[-3000:]
                        break
                    except OSError:
                        continue

        return self._parse_kernel_logs(lines) if lines else []

    @staticmethod
    def _parse_log_timestamp(line: str) -> Optional[datetime]:
        """Parse ISO-8601 (journalctl -o short-iso) or syslog timestamp prefix."""
        m_iso = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z)?)", line)
        if m_iso:
            ts_str = m_iso.group(1)
            if ts_str.endswith("Z"):
                ts_str = ts_str[:-1] + "+00:00"
            elif re.search(r"[+-]\d{4}$", ts_str):
                ts_str = ts_str[:-2] + ":" + ts_str[-2:]
            try:
                dt = datetime.fromisoformat(ts_str)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        m_sys = re.match(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+", line)
        if m_sys:
            try:
                dt = datetime.strptime(f"{datetime.now().year} {m_sys.group(1)}", "%Y %b %d %H:%M:%S")
                return dt.astimezone(timezone.utc)
            except ValueError:
                pass
        return None

    def _parse_kernel_logs(self, lines: List[str]) -> List[USBDevice]:
        """Reconstruct USB devices and plug/unplug timelines from Linux kernel log lines."""
        active_by_bus: Dict[str, Dict[str, Any]] = {}
        by_key: Dict[str, USBDevice] = {}

        for raw in lines:
            line = raw.strip()
            ts = self._parse_log_timestamp(line)

            m_found = self._RE_USB_FOUND.search(line)
            if m_found:
                bus_id, vid, pid = m_found.group(1), m_found.group(2).lower(), m_found.group(3).lower()
                active_by_bus[bus_id] = {
                    "vid": vid,
                    "pid": pid,
                    "product": None,
                    "manufacturer": None,
                    "serial": None,
                    "ts": ts,
                }
                continue

            m_field = self._RE_USB_FIELD.search(line)
            if m_field:
                bus_id, field_name, val = m_field.group(1), m_field.group(2), m_field.group(3).strip()
                rec = active_by_bus.get(bus_id)
                if rec:
                    if field_name == "Product":
                        rec["product"] = val
                    elif field_name == "Manufacturer":
                        rec["manufacturer"] = val
                    elif field_name == "SerialNumber":
                        rec["serial"] = val

                    serial = rec.get("serial") or f"bus-{bus_id}"
                    new_key = f"{rec['vid']}:{rec['pid']}:{serial}".upper()
                    old_key = rec.get("dev_key")
                    mfr = rec.get("manufacturer")
                    prod = rec.get("product")
                    fname = f"{mfr or ''} {prod or ''}".strip() or "USB Device"
                    ev_ts = rec.get("ts") or ts

                    # Upgrade temporary bus-keyed record once SerialNumber arrives
                    if old_key and old_key != new_key and old_key in by_key:
                        temp_dev = by_key.pop(old_key)
                        if new_key in by_key:
                            dev = by_key[new_key]
                            if ev_ts and (not dev.last_connect or ev_ts > dev.last_connect):
                                dev.last_connect = ev_ts
                                dev.properties.setdefault("timeline", []).append({
                                    "timestamp": ev_ts.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
                                    "event": "LAST_CONNECT (kernel log)",
                                })
                        else:
                            temp_dev.serial_number = serial
                            by_key[new_key] = temp_dev
                        rec["dev_key"] = new_key

                    dev = by_key.get(new_key)
                    if not dev:
                        dev = USBDevice(
                            vendor_id=rec["vid"],
                            product_id=rec["pid"],
                            serial_number=serial,
                            friendly_name=fname,
                            vendor_name=mfr,
                            product_description=prod,
                            first_connect=ev_ts,
                            last_connect=ev_ts,
                            properties={"timeline": []},
                        )
                        if ev_ts:
                            dev.properties["timeline"].append({
                                "timestamp": ev_ts.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
                                "event": "FIRST_CONNECT (kernel log)",
                            })
                        by_key[new_key] = dev
                        rec["dev_key"] = new_key
                    else:
                        if mfr and not dev.vendor_name:
                            dev.vendor_name = mfr
                        if prod and not dev.product_description:
                            dev.product_description = prod
                        if fname != "USB Device":
                            dev.friendly_name = fname
                continue

            m_disc = self._RE_USB_DISCONNECT.search(line)
            if m_disc:
                bus_id = m_disc.group(1)
                rec = active_by_bus.pop(bus_id, None)
                if rec and ts:
                    serial = rec.get("serial") or f"bus-{bus_id}"
                    key = f"{rec['vid']}:{rec['pid']}:{serial}".upper()
                    dev = by_key.get(key)
                    if dev:
                        dev.last_removed = ts
                        dev.properties.setdefault("timeline", []).append({
                            "timestamp": ts.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
                            "event": "REMOVED (kernel log)",
                        })

        return list(by_key.values())

    def _scan_recently_used(self, devices: List[USBDevice], xbel_paths: Optional[List[str]] = None) -> None:
        """Correlate GNOME/GTK recently-used.xbel entries pointing to USB mount points."""
        mount_to_devs: Dict[str, List[USBDevice]] = {}
        for d in devices:
            if not d.drive_letter:
                continue
            for mp in d.drive_letter.split(","):
                mp_clean = mp.strip().rstrip("/")
                if mp_clean and mp_clean != "/":
                    mount_to_devs.setdefault(mp_clean, []).append(d)

        if not mount_to_devs:
            return

        if xbel_paths is None:
            xbel_paths = glob.glob("/home/*/.local/share/recently-used.xbel")
            user_xbel = os.path.expanduser("~/.local/share/recently-used.xbel")
            if user_xbel not in xbel_paths:
                xbel_paths.append(user_xbel)

        from urllib.parse import unquote
        for xp in xbel_paths:
            if not os.path.exists(xp):
                continue
            try:
                with open(xp, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(512 * 1024)
                for uri in re.findall(r'href="(file://[^"]+)"', content):
                    fpath = unquote(uri[7:])
                    for mp, targets in mount_to_devs.items():
                        if fpath == mp or fpath.startswith(mp + "/"):
                            for d in targets:
                                recent = d.properties.setdefault("recent_files", [])
                                if fpath not in recent and len(recent) < 10:
                                    recent.append(fpath)
            except OSError:
                continue

    def _merge_linux_devices(self, live_devs: List[USBDevice], hist_devs: List[USBDevice]) -> List[USBDevice]:
        """Merge live sysfs devices with historic kernel-log devices."""
        unique: Dict[str, USBDevice] = {}

        def _dev_key(d: USBDevice) -> str:
            ser = (d.serial_number or "").strip().upper()
            if ser.startswith(("SYSFS-", "BUS-")):
                ser = ser.split("-", 1)[1]
            return f"{d.vendor_id}:{d.product_id}:{ser}".lower()

        for d in live_devs + hist_devs:
            k = _dev_key(d)
            if k not in unique:
                unique[k] = d
            else:
                ex = unique[k]
                if d.first_connect and (not ex.first_connect or d.first_connect < ex.first_connect):
                    ex.first_connect = d.first_connect
                if d.last_connect and (not ex.last_connect or d.last_connect > ex.last_connect):
                    ex.last_connect = d.last_connect
                if d.last_removed and (not ex.last_removed or d.last_removed > ex.last_removed):
                    ex.last_removed = d.last_removed
                if (not ex.friendly_name or ex.friendly_name == "USB Device") and d.friendly_name:
                    ex.friendly_name = d.friendly_name
                if not ex.vendor_name and d.vendor_name:
                    ex.vendor_name = d.vendor_name
                if not ex.product_description and d.product_description:
                    ex.product_description = d.product_description
                if d.drive_letter and not ex.drive_letter:
                    ex.drive_letter = d.drive_letter
                if d.properties:
                    for pk, pv in d.properties.items():
                        if pk == "timeline":
                            ex.properties.setdefault("timeline", []).extend(pv)
                        elif pk not in ex.properties:
                            ex.properties[pk] = pv

        return list(unique.values())

    def _read(self, path, default):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read().strip()
        except Exception:
            return default
