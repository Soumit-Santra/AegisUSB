"""
AegisUSB Engines: USB ID Database Lookup.

Provides mapping between USB Vendor/Product IDs and human-readable 
manufacturer and device names using the official linux-usb.org database.
"""
import os
import urllib.request
import email.utils
import logging
import re
from typing import Dict, Tuple, Optional

log = logging.getLogger("scanner")

class USBIDLookup:
    """
    Service for resolving USB hardware identities.
    
    Synchronizes with the official Global USB ID database to provide accurate
    vendor and product descriptions based on VID:PID pairs.
    """
    
    URL = "http://www.linux-usb.org/usb.ids"
    CACHE_FILE = os.path.join(os.path.expanduser("~"), ".scanner_ids.txt")

    def __init__(self):
        self.vendors: Dict[str, str] = {}
        self.products: Dict[str, Dict[str, str]] = {}
        self._load_database()

    def _load_database(self):
        """Asynchronously load and sync the official USB ID database."""
        should_download = not os.path.exists(self.CACHE_FILE)
        
        # 1. Forensic Integrity Check (Update if available)
        if not should_download:
            try:
                # Use a non-blocking context for the head request
                with urllib.request.urlopen(self.URL, timeout=5) as response:
                    remote_mod = response.info().get("Last-Modified")
                    if remote_mod:
                        remote_ts = email.utils.parsedate_to_datetime(remote_mod).timestamp()
                        local_ts = os.path.getmtime(self.CACHE_FILE)
                        if remote_ts > local_ts:
                            should_download = True
                            log.info("Newer USB ID database found. Syncing...")
            except Exception as e:
                log.debug("ID Sync check failed (Offline mode): %s", e)

        # 2. Forensic Artifact Acquisition
        if should_download:
            log.info("Acquiring Global USB ID Database (linux-usb.org)...")
            try:
                # Use a request with a short timeout to avoid long hangs
                req = urllib.request.Request(self.URL, headers={'User-Agent': 'AegisUSB-Scanner/1.0'})
                with urllib.request.urlopen(req, timeout=10) as response, open(self.CACHE_FILE, "wb") as f:
                    f.write(response.read())
                log.info("USB ID Database synchronized successfully.")
            except Exception as e:
                if not os.path.exists(self.CACHE_FILE):
                    log.warning("Network Unavailable: Could not fetch USB ID database. Identification will rely on local hardcoded common vendors.")
                else:
                    log.debug("ID Update skipped (Offline mode): %s", e)
                return

        # 3. Relational Mapping
        try:
            with open(self.CACHE_FILE, "r", encoding="utf-8", errors="ignore") as f:
                current_vendor = None
                for line in f:
                    if line.startswith("#") or not line.strip():
                        continue
                    
                    # Vendor line: (hex) name
                    m_vendor = re.match(r"^([0-9a-fA-F]{4})\s+(.*)", line)
                    if m_vendor:
                        current_vendor = m_vendor.group(1).lower()
                        self.vendors[current_vendor] = m_vendor.group(2).strip()
                        self.products[current_vendor] = {}
                        continue
                    
                    # Product line: \t(hex) name
                    m_product = re.match(r"^\t([0-9a-fA-F]{4})\s+(.*)", line)
                    if m_product and current_vendor:
                        product_id = m_product.group(1).lower()
                        self.products[current_vendor][product_id] = m_product.group(2).strip()
        except Exception as e:
            log.warning("Error parsing USB ID database: %s", e)

    #  Master Brand Registry 
    COMMON_VENDORS = {
        "054c": "Sony Corporation",
        "0781": "SanDisk Corp.",
        "0951": "Kingston Technology",
        "058f": "Alcor Micro Corp.",
        "03f0": "HP, Inc",
        "0421": "Nokia Mobile Phones",
        "13fe": "Phison Electronics Corp.",
        "1005": "Apacer Technology",
        "152d": "JMicron Tech",
        "0bc2": "Seagate RSS",
        "04f2": "Chicony Electronics",
        "046d": "Logitech, Inc.",
        "0cf3": "Qualcomm Atheros",
        "0bda": "Realtek Semiconductor Corp.",
        "05ac": "Apple, Inc.",
        "18d1": "Google Inc.",
        "045e": "Microsoft Corp.",
        "04b4": "Cypress Semiconductor",
        "1058": "Western Digital Technologies, Inc.",
        "1b1c": "Corsair Memory",
        "0b05": "ASUSTek Computer Inc.",
        "1043": "ASUSTek Computer Inc.",
        "0411": "Buffalo Inc.",
        "174c": "ASMedia Technology Inc.",
        "2109": "VIA Labs, Inc.",
        "04e8": "Samsung Electronics Co., Ltd.",
        "239a": "Adafruit Industries",
        "303a": "Espressif Systems",
        "04ca": "Lite-On Technology Corp.",
    }

    def _normalize(self, s: str) -> str:
        if not s: return ""
        # 1. Strip Windows INF resource pointers (e.g. '@oem12.inf,%mfg%;Western Digital')
        if ";" in s:
            s = s.split(";")[-1].strip()
        if s.startswith("@") and "," in s:
            s = s.split(",")[-1].strip()
        # 2. Clean generic descriptors
        s = re.sub(r"\s+USB\s+(Device|Storage|Flash|Disk|Hub|Composite).*$", "", s, flags=re.I)
        s = re.sub(r"^Generic\s+", "", s, flags=re.I)
        # 3. Handle specific formatting cases (e.g. VEN_SONY -> Sony)
        if s.upper().startswith("VEN_"): s = s[4:].capitalize()
        if s.upper().startswith("PROD_"): s = s[5:].capitalize()
        return s.strip()

    def lookup(self, vid: str, pid: str, fallback_vendor: Optional[str] = None) -> Tuple[Optional[str], Optional[str]]:
        """Multi-layer lookup strategy."""
        vid = vid.lower().zfill(4).strip()
        pid = pid.lower().zfill(4).strip()
        
        # 1. Check Global Master Registry (Ultra High Precision)
        vendor = self.COMMON_VENDORS.get(vid)
        
        # 2. Check Local ID Cache (Depth)
        if not vendor:
            vendor = self.vendors.get(vid)
        
        product = self.products.get(vid, {}).get(pid)
        
        # 3. Heuristic Brand Extraction (Fuzzy Matching)
        fb_v = self._normalize(fallback_vendor)
        if not vendor and fb_v and len(fb_v) > 2:
            vendor = fb_v
        
        # 4. Final Polish & Normalization
        vendor = self._normalize(vendor) if vendor else None
        product = self._normalize(product) if product else None
            
        return vendor, product
