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
from datetime import datetime
from typing import List, Optional, Set, Dict, Tuple, Any
from ..core.device import USBDevice

log = logging.getLogger("scanner")

def _fmt_size(size_str: str) -> str:
    try:
        if not size_str or size_str == "0" or size_str.lower() == "unknown":
            return "Unknown"
        clean = re.sub(r'[^\d.]', '', str(size_str))
        if not clean: return "Unknown"
        val = float(clean)
        if val <= 0: return "Unknown"
        units = ["B", "KB", "MB", "GB", "TB"]
        idx = 0
        while val >= 1024 and idx < len(units)-1:
            val /= 1024; idx += 1
        return f"{val:.1f} {units[idx]}"
    except: return "Unknown"

class BehavioralBaseline:
    """
    Forensic Baseline Engine for tracking hardware history.
    
    Identifies anomalies by comparing current device connections against a 
    persistent history of known serial numbers, vendors, and authorized 
    connection time windows.
    """
    WORKING_HOURS = (6, 22)
    _JSON_FILE = os.path.join(os.path.expanduser("~"), ".scanner_baseline.json")

    def __init__(self, conn=None, db_lock=None):
        self.conn, self.db_lock = conn, db_lock or threading.Lock()
        self._known_vendors, self._known_serials, self._known_users = set(), set(), set()
        self._load_baseline()

    def _load_baseline(self):
        """Load known hardware history from local persistence."""
        try:
            if os.path.exists(self._JSON_FILE):
                with open(self._JSON_FILE, encoding="utf-8") as f:
                    data = json.load(f).get(platform.node(), {})
                    for v in data.get("vendors", []): self._known_vendors.add(v.lower())
                    for s in data.get("serials", []): self._known_serials.add(s)
                    for u in data.get("users", []):   self._known_users.add(u.lower())
        except Exception as e:
            log.debug("Forensic Baseline: Persistence load failure: %s", e)

    def _get_reg_safe(self, key, val_name):
        import winreg
        try:
            val, _ = winreg.QueryValueEx(key, val_name)
            if isinstance(val, str) and ";" in val:
                return val.split(";")[-1].strip()
            return val
        except Exception as e: 
            log.debug("Registry: Failed to read %s: %s", val_name, e)
            return "Unknown"

    def update(self, device: USBDevice):
        """Safely record new hardware into the persistent history."""
        modified = False
        serial = (device.serial_number or "UNKNOWN").upper()
        if serial != "UNKNOWN" and serial not in self._known_serials:
            self._known_serials.add(serial)
            modified = True
        
        v_name = (device.vendor_name or "").lower().strip()
        if v_name and v_name not in self._known_vendors:
            self._known_vendors.add(v_name)
            modified = True

        if modified:
            self._save_history()

    def _save_history(self):
        """Persist updated history into the local forensic database."""
        try:
            with open(self._JSON_FILE, "w", encoding="utf-8") as f:
                json.dump({
                    platform.node(): {
                        "vendors": list(self._known_vendors),
                        "serials": list(self._known_serials),
                        "users":   list(self._known_users),
                        "last_updated": datetime.now().isoformat()
                    }
                }, f, indent=2)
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
            if hw_sig != "0000:0000":
                # Check if this specific serial number is new
                new_serial = self._known_serials and device.serial_number not in self._known_serials
                # Check if this entire BRAND is new to this machine
                new_vendor = v_name and self._known_vendors and v_name.lower() not in self._known_vendors

                if new_serial:
                    label = f"{v_name} ({hw_sig})" if v_name else hw_sig
                    device.anomaly_alerts.append(f"NEW_HARDWARE: '{label}' is new to this system")
                    if new_vendor:
                        device.anomaly_alerts.append(f"NEW_VENDOR_ORIGIN: Brand '{v_name}' has no history on this host")

            # 3. Forensic Timeline Check
            if not (self.WORKING_HOURS[0] <= now.hour < self.WORKING_HOURS[1]):
                device.anomaly_alerts.append(f"UNAUTHORIZED_TIME: connected at {now.strftime('%H:%M')}")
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
        "{36fc9e60-c465-11cf-8056-444553540000}": "USB Hub",
        "{4d36e972-e325-11ce-bfc1-08002be10318}": "Network Adapter",
        "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}": "HID Device",
    }

    def scan(self) -> List[USBDevice]:
        """
        Orchestrate a comprehensive USB hardware scan on Windows.
        
        Merges results from hardware storage, generic USB stacks, HID stacks,
        and WMI for the most accurate forensic picture.
        """
        devices = []
        try:
            import winreg
            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as reg:
                #  Branch 1: Specialized Storage Info 
                devices.extend(self._scan_usbstor(reg))
                #  Branch 2: Generic USB Info (All Devices) 
                devices.extend(self._scan_usb(reg))
                #  Branch 3: Input Devices (Mice/Keyboards) 
                devices.extend(self._scan_hid(reg))
                
                self._enrich_usb_info(reg, devices)
                self._add_mount_info(reg, devices)
                self._add_timestamps(devices)
        except Exception as e:
            log.warning("Windows scan limited: %s", e)
        
        # Merge with WMI results for live devices
        wmi_devices = self._scan_with_wmi()
        return self._merge_devices(devices, wmi_devices)

    def _scan_hid(self, reg) -> List[USBDevice]:
        import winreg
        devices = []
        try:
            with winreg.OpenKey(reg, self.REG_PATHS["hid"]) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    vid_pid = winreg.EnumKey(key, i)
                    if "VID_" not in vid_pid and "PID_" not in vid_pid: continue
                    with winreg.OpenKey(key, vid_pid) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            with winreg.OpenKey(vp_key, serial) as s_key:
                                friendly = self._get_reg_safe(s_key, "FriendlyName")
                                mfr      = self._get_reg_safe(s_key, "Mfg")
                                desc     = self._get_reg_safe(s_key, "DeviceDesc")
                                guid     = self._get_reg_safe(s_key, "ClassGUID")
                                devices.append(USBDevice(
                                    vendor_id=self._parse_pnp(vid_pid, "VID"),
                                    product_id=self._parse_pnp(vid_pid, "PID"),
                                    serial_number=serial.split("&")[0],
                                    friendly_name=friendly or desc,
                                    vendor_name=mfr,
                                    product_description=desc,
                                    device_class=self.CLASS_MAP.get(guid.lower(), "HID Device")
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
                    if "VID_" not in vid_pid and "PID_" not in vid_pid: continue
                    with winreg.OpenKey(key, vid_pid) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            with winreg.OpenKey(vp_key, serial) as s_key:
                                friendly = self._get_reg_safe(s_key, "FriendlyName")
                                mfr      = self._get_reg_safe(s_key, "Mfg")
                                desc     = self._get_reg_safe(s_key, "DeviceDesc")
                                devices.append(USBDevice(
                                    vendor_id=self._parse_pnp(vid_pid, "VID"),
                                    product_id=self._parse_pnp(vid_pid, "PID"),
                                    serial_number=serial.split("&")[0],
                                    friendly_name=friendly or desc,
                                    vendor_name=mfr,
                                    product_description=desc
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
                    with winreg.OpenKey(key, vp) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            with winreg.OpenKey(vp_key, serial) as s_key:
                                friendly = self._get_reg_safe(s_key, "FriendlyName")
                                devices.append(USBDevice(
                                    vendor_id=self._parse_vp(vp, "vid"),
                                    product_id=self._parse_vp(vp, "pid"),
                                    serial_number=serial.split("&")[0],
                                    friendly_name=friendly,
                                    device_class="Mass Storage"
                                ))
        except Exception as e:
            log.debug("USBSTOR registry scan incomplete: %s", e)
        return devices

    def _scan_with_wmi(self) -> List[USBDevice]:
        devices = []
        try:
            ps = 'Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq "USB" } | Select Model,SerialNumber,Size,PNPDeviceID | ConvertTo-Json'
            res = subprocess.run(["powershell", "-Command", ps], capture_output=True, text=True, timeout=10)
            if res.returncode == 0 and res.stdout:
                data = json.loads(res.stdout)
                if not isinstance(data, list): data = [data]
                for item in data:
                    pnp = item.get("PNPDeviceID", "")
                    devices.append(USBDevice(
                        vendor_id=self._parse_pnp(pnp, "VID"),
                        product_id=self._parse_pnp(pnp, "PID"),
                        serial_number=(item.get("SerialNumber") or "").strip(),
                        friendly_name=item.get("Model"),
                        size=_fmt_size(str(item.get("Size", ""))),
                        device_class="Mass Storage"
                    ))
        except Exception as e:
            log.debug("WMI disk enumeration failed: %s", e)
        return devices

    def _enrich_usb_info(self, reg, devices):
        import winreg
        try:
            with winreg.OpenKey(reg, self.REG_PATHS["usb"]) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    vp_str = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, vp_str) as vp_key:
                        for j in range(winreg.QueryInfoKey(vp_key)[0]):
                            serial = winreg.EnumKey(vp_key, j)
                            clean_s = serial.split("&")[0].upper().strip()
                            for d in devices:
                                if d.serial_number.upper().strip() == clean_s:
                                    # We found a match! Capture real IDs
                                    if d.vendor_id == "0000": d.vendor_id = self._parse_pnp(vp_str, "VID")
                                    if d.product_id == "0000": d.product_id = self._parse_pnp(vp_str, "PID")
                                    
                                    with winreg.OpenKey(vp_key, serial) as s_key:
                                        if not d.vendor_name or d.vendor_name == "Unknown":
                                            d.vendor_name = self._get_reg_safe(s_key, "Mfg")
                                        if not d.product_description or d.product_description == "Unknown":
                                            d.product_description = self._get_reg_safe(s_key, "DeviceDesc")
        except Exception as e:
            log.debug("USB enrichment pass failed: %s", e)

    def _add_mount_info(self, reg, devices):
        import winreg
        try:
            with winreg.OpenKey(reg, self.REG_PATHS["mounted"]) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    name, val, _ = winreg.EnumValue(key, i)
                    if "DosDevices" in name:
                        dl = name.replace("\\DosDevices\\", "")
                        if isinstance(val, bytes):
                            vstr = val.decode("utf-16le", errors="ignore")
                            for d in devices:
                                if d.serial_number.lower() in vstr.lower(): d.drive_letter = dl
        except Exception as e:
            log.debug("Mount point resolution failed: %s", e)

    def _add_timestamps(self, devices):
        # Placeholder for SetupAPI and EventLog enrichment recovered from context
        pass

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
        if key == "vid": m = re.search(r"Ven_([^_&]+)", s)
        else: m = re.search(r"Prod_([^_&]+)", s)
        return m.group(1)[:16] if m else "0000"

    def _parse_pnp(self, s, key):
        m = re.search(rf"{key}_([0-9A-F]{{4}})", s, re.I)
        return m.group(1).lower() if m else "0000"

    def _merge_devices(self, reg_devs, wmi_devs):
        """Intelligently merge devices from multiple sources by Serial Number."""
        unique = {} # Key: serial.upper()
        
        for d in reg_devs + wmi_devs:
            s = (d.serial_number or "").split("&")[0].upper().strip()
            if not s or s == "UNKNOWN": continue
            
            if s not in unique:
                unique[s] = d
            else:
                existing = unique[s]
                # Prioritize 'Real' IDs over '0000' fallbacks
                if existing.vendor_id == "0000" and d.vendor_id != "0000":
                    existing.vendor_id = d.vendor_id
                if existing.product_id == "0000" and d.product_id != "0000":
                    existing.product_id = d.product_id
                
                # Prioritize descriptive fields
                if (not existing.friendly_name or "Unknown" in existing.friendly_name) and d.friendly_name:
                    existing.friendly_name = d.friendly_name
                if (not existing.vendor_name or "Unknown" in existing.vendor_name) and d.vendor_name:
                    existing.vendor_name = d.vendor_name
                if (not existing.product_description or "Unknown" in existing.product_description) and d.product_description:
                    existing.product_description = d.product_description
                
                # Keep vital metadata
                if d.drive_letter: existing.drive_letter = d.drive_letter
                if d.size and d.size != "Unknown": existing.size = d.size
                if d.device_path: existing.device_path = d.device_path

        return list(unique.values())

class LinuxDiscovery:
    """
    Hardware discovery engine for Linux systems.
    
    Interfaces with the sysfs filesystem (/sys/bus/usb/devices) to 
    enumerate connected USB hardware.
    """
    def scan(self) -> List[USBDevice]:
        """Enumerate USB devices via the Linux sysfs kernel interface."""
        devices = []
        for path in glob.glob("/sys/bus/usb/devices/[0-9]*-*"):
            try:
                vid = self._read(f"{path}/idVendor", "0000")
                pid = self._read(f"{path}/idProduct", "0000")
                serial = self._read(f"{path}/serial", "Unknown")
                mfr, prod = self._read(f"{path}/manufacturer", ""), self._read(f"{path}/product", "")
                devices.append(USBDevice(
                    vendor_id=vid, product_id=pid, serial_number=serial,
                    friendly_name=f"{mfr} {prod}".strip() or "USB Device",
                    vendor_name=mfr or None, product_description=prod or None,
                    device_path=path
                ))
            except Exception as e:
                log.debug("Linux USB sysfs read failed for %s: %s", path, e)
        return devices

    def _read(self, path, default):
        try:
            with open(path, "r") as f: return f.read().strip()
        except: return default
