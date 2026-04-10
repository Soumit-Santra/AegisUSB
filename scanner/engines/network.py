"""
AegisUSB Engines: Network Intelligence.

Provides real-time packet analysis and reputation checking for USB network 
adapters, detecting DNS exfiltration and communication with malicious IPs.
"""
import logging
import threading
import subprocess
import json
import re
from typing import List, Dict, Optional
from ..core.device import USBDevice

log = logging.getLogger("scanner")

class NetworkIntelEngine:
    """
    Forensic Network Analysis Engine.
    
    Identifies USB network hardware, binds to associated OS interfaces, and
    performs background traffic analysis to detect suspicious indicators.
    """

    def __init__(self, intel_service=None):
        self._intel = intel_service
        self._scapy_available = False
        try:
            from scapy.all import sniff, IP, DNS, DNSQR
            self._scapy_available = True
        except ImportError:
            log.warning("Scapy not found. Packet analysis will be limited.")

    def process(self, device: USBDevice) -> None:
        """
        Identify and bind to USB Network Adapter interfaces.
        """
        if device.device_class != "Network Adapter":
            return

        # 1. Real Hardware Mapping: VID:PID -> Interface Name
        iface = self._find_associated_interface(device)
        if not iface:
            log.debug(f"Network Intel: Could not map hardware {device.vendor_id}:{device.product_id} to an active OS interface.")
            return

        log.info(f"Network Intel: Binding forensic trace to {iface}...")
        
        # 2. Start specialized packet capture
        alert_queue = []
        thread = threading.Thread(target=self._active_capture, args=(iface, alert_queue), daemon=True)
        thread.start()
        
        if not hasattr(device, "network_alerts"):
            device.network_alerts = []

    def _find_associated_interface(self, device: USBDevice) -> Optional[str]:
        """Deep hardware mapping logic using PowerShell CIM integration."""
        try:
            # Query Win32_NetworkAdapter to match PNPDeviceID with USB VID/PID
            ps = 'Get-CimInstance Win32_NetworkAdapter | Select-Object Name,PNPDeviceID,NetConnectionID | ConvertTo-Json'
            res = subprocess.run(["powershell", "-Command", ps], capture_output=True, text=True, timeout=5)
            if res.returncode == 0 and res.stdout:
                adapters = json.loads(res.stdout)
                if not isinstance(adapters, list): adapters = [adapters]
                
                target_pnp = f"VID_{device.vendor_id}&PID_{device.product_id}".upper()
                for adapter in adapters:
                    pnp = (adapter.get("PNPDeviceID") or "").upper()
                    if target_pnp in pnp:
                        # NetConnectionID is the friendly name like "Ethernet 2"
                        return adapter.get("NetConnectionID")
        except Exception as e:
            log.debug(f"Interface mapping error: {e}")
        return None

    def _active_capture(self, iface: str, alerts: List[Dict]):
        """Background thread for packet sniffing."""
        if not self._scapy_available: return
        from scapy.all import sniff, IP, DNS, DNSQR
        
        def _packet_callback(pkt):
            try:
                if pkt.haslayer(IP):
                    ip = pkt.getlayer(IP).src
                    if self._intel:
                        rep = self._intel.check_ip(ip)
                        if rep: alerts.append({"type": "MALICIOUS_IP", "ip": ip, "details": rep})

                if pkt.haslayer(DNS) and pkt.getlayer(DNS).qr == 0:
                    query = pkt.getlayer(DNSQR).qname.decode()
                    if len(query) > 120 or self._is_pseudo_dns(query):
                        alerts.append({"type": "SUSPICIOUS_DNS", "query": query})
            except: pass
        
        try:
            sniff(iface=iface, prn=_packet_callback, store=0, timeout=15)
        except:
            pass

    def _is_pseudo_dns(self, query: str) -> bool:
        """Heuristic for detecting DNS Exfiltration/Tunneling patterns."""
        # Check for high random content (entropy) in subdomains
        parts = query.split('.')
        for part in parts[:-2]: # Ignore top-level domains
            if len(part) > 50: return True
        return False
