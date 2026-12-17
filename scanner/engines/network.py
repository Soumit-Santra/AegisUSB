"""
AegisUSB Engines: Network Intelligence.

Provides real-time packet analysis and reputation checking for USB network 
adapters, detecting DNS exfiltration and communication with malicious IPs.
"""
import ipaddress
import json
import logging
import os
import platform
import subprocess
from typing import List, Dict, Optional, Set
from ..core.device import USBDevice

log = logging.getLogger("scanner")


class NetworkIntelEngine:
    """
    Forensic Network Analysis Engine.

    Identifies USB network hardware, binds to associated OS interfaces, and
    performs bounded traffic analysis to detect suspicious indicators.
    """

    def __init__(self, intel_service=None, capture_timeout: int = 5):
        self._intel = intel_service
        self._capture_timeout = capture_timeout
        self._ip_cache: Dict[str, Optional[Dict]] = {}
        self._scapy_available = False
        try:
            from scapy.all import sniff, IP, DNS, DNSQR  # noqa: F401
            self._scapy_available = True
        except ImportError:
            log.warning("Scapy not found. Packet analysis will be limited.")

    def process(self, device: USBDevice) -> None:
        """Identify and capture bounded traffic on USB Network Adapter interfaces."""
        if device.device_class != "Network Adapter" and device.device_type != "Network Adapter":
            return

        iface = self._find_associated_interface(device)
        if not iface:
            log.debug(
                "Network Intel: Could not map hardware %s:%s to an active OS interface.",
                device.vendor_id,
                device.product_id,
            )
            return

        log.info("Network Intel: Capturing forensic trace on %s (%ss)...", iface, self._capture_timeout)
        alerts: List[Dict] = []
        self._active_capture(iface, alerts)
        if alerts:
            device.network_alerts.extend(alerts)

    def _find_associated_interface(self, device: USBDevice) -> Optional[str]:
        """Resolve OS network interface name for a USB network adapter."""
        sys_name = platform.system()
        if sys_name == "Darwin":
            return self._find_associated_interface_macos(device)
        if sys_name != "Windows":
            return self._find_associated_interface_linux(device)

        try:
            ps = (
                "Get-CimInstance Win32_NetworkAdapter | "
                "Select-Object Name,PNPDeviceID,NetConnectionID | ConvertTo-Json"
            )
            res = subprocess.run(["powershell", "-Command", ps], capture_output=True, text=True, timeout=5)
            if res.returncode == 0 and res.stdout:
                adapters = json.loads(res.stdout)
                if not isinstance(adapters, list):
                    adapters = [adapters]

                target_pnp = f"VID_{device.vendor_id}&PID_{device.product_id}".upper()
                for adapter in adapters:
                    pnp = (adapter.get("PNPDeviceID") or "").upper()
                    if target_pnp in pnp:
                        return adapter.get("NetConnectionID")
        except Exception as e:
            log.debug("Interface mapping error: %s", e)
        return None

    def _find_associated_interface_linux(
        self, device: USBDevice, net_root: str = "/sys/class/net"
    ) -> Optional[str]:
        """Match /sys/class/net/<iface> to a USB device via sysfs parent VID:PID or path."""
        if not os.path.isdir(net_root):
            return None
        vid_target = (device.vendor_id or "").lower().zfill(4)
        pid_target = (device.product_id or "").lower().zfill(4)
        real_usb_path = os.path.realpath(device.device_path) if device.device_path and os.path.exists(device.device_path) else None

        try:
            for iface in sorted(os.listdir(net_root)):
                dev_link = os.path.join(net_root, iface, "device")
                if not os.path.exists(dev_link):
                    continue
                cur = os.path.realpath(dev_link)
                if real_usb_path and (cur == real_usb_path or cur.startswith(real_usb_path + "/")):
                    return iface
                # Walk up to 4 parent directories in sysfs to locate idVendor/idProduct
                for _ in range(4):
                    v_file = os.path.join(cur, "idVendor")
                    p_file = os.path.join(cur, "idProduct")
                    if os.path.exists(v_file) and os.path.exists(p_file):
                        try:
                            with open(v_file, "r", encoding="utf-8", errors="ignore") as vf, \
                                 open(p_file, "r", encoding="utf-8", errors="ignore") as pf:
                                v = vf.read().strip().lower().zfill(4)
                                p = pf.read().strip().lower().zfill(4)
                            if v == vid_target and p == pid_target:
                                return iface
                        except OSError:
                            pass
                    parent = os.path.dirname(cur)
                    if parent == cur:
                        break
                    cur = parent
        except OSError as e:
            log.debug("Linux interface mapping error: %s", e)
        return None

    @staticmethod
    def _parse_macos_hardwareports(text: str, device: USBDevice) -> Optional[str]:
        """Parse `networksetup -listallhardwareports` output to find macOS BSD interface (e.g. en5)."""
        if not text:
            return None
        needles = [
            s.lower()
            for s in (device.friendly_name, device.product_description, device.vendor_name)
            if s and len(s.strip()) > 3
        ]
        if not needles:
            return None
        current_port = ""
        for raw in text.splitlines():
            line = raw.strip()
            if line.lower().startswith("hardware port:"):
                current_port = line.split(":", 1)[1].strip().lower()
            elif line.lower().startswith("device:"):
                iface = line.split(":", 1)[1].strip()
                if current_port and any(n in current_port or current_port in n for n in needles):
                    return iface
                current_port = ""
        return None

    def _find_associated_interface_macos(self, device: USBDevice) -> Optional[str]:
        """Resolve macOS BSD interface (enX) for USB Ethernet/Wi-Fi adapters."""
        try:
            res = subprocess.run(
                ["networksetup", "-listallhardwareports"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and res.stdout:
                return self._parse_macos_hardwareports(res.stdout, device)
        except Exception as e:
            log.debug("macOS interface mapping error: %s", e)
        return None

    @staticmethod
    def _is_public_ip(ip_str: str) -> bool:
        try:
            return ipaddress.ip_address(ip_str).is_global
        except ValueError:
            return False

    def _check_ip_cached(self, ip_str: str) -> Optional[Dict]:
        if not self._intel or not self._is_public_ip(ip_str):
            return None
        if ip_str not in self._ip_cache:
            self._ip_cache[ip_str] = self._intel.check_ip(ip_str)
        return self._ip_cache[ip_str]

    def _active_capture(self, iface: str, alerts: List[Dict]) -> None:
        """Bounded packet capture and inspection."""
        if not self._scapy_available:
            return
        from scapy.all import sniff, IP, DNS, DNSQR

        seen_ips: Set[str] = set()
        seen_queries: Set[str] = set()

        def _packet_callback(pkt):
            try:
                if pkt.haslayer(IP):
                    layer = pkt.getlayer(IP)
                    for ip_addr in (layer.src, layer.dst):
                        if ip_addr and ip_addr not in seen_ips:
                            seen_ips.add(ip_addr)
                            rep = self._check_ip_cached(ip_addr)
                            if rep:
                                alerts.append({
                                    "type": "MALICIOUS_IP",
                                    "ip": ip_addr,
                                    "details": rep,
                                    "message": (
                                        f"Malicious IP {ip_addr} flagged by "
                                        f"{rep.get('source', 'Intel')} (score {rep.get('score', '?')})"
                                    ),
                                })

                if pkt.haslayer(DNS) and pkt.getlayer(DNS).qr == 0 and pkt.haslayer(DNSQR):
                    raw_q = pkt.getlayer(DNSQR).qname
                    query = raw_q.decode(errors="replace") if isinstance(raw_q, bytes) else str(raw_q)
                    query = query.rstrip(".")
                    if query and query not in seen_queries and (len(query) > 120 or self._is_pseudo_dns(query)):
                        seen_queries.add(query)
                        alerts.append({
                            "type": "SUSPICIOUS_DNS",
                            "query": query,
                            "message": f"Suspicious high-length DNS query: {query[:80]}",
                        })
            except Exception as e:
                log.debug("Packet callback error: %s", e)

        try:
            sniff(iface=iface, prn=_packet_callback, store=0, timeout=self._capture_timeout)
        except Exception as e:
            log.debug("Packet sniff failed on %s: %s", iface, e)

    def _is_pseudo_dns(self, query: str) -> bool:
        """Heuristic for detecting DNS Exfiltration/Tunneling patterns."""
        parts = query.split(".")
        for part in parts[:-2]:
            if len(part) > 50:
                return True
        return False
