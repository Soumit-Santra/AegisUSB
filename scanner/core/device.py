"""
AegisUSB Core: Forensic Device Data Model.

Defines the centralized data structure for representing USB hardware state,
security metadata, and results from various scanning engines.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Dict, Any

@dataclass
class USBDevice:
    """
    A comprehensive container for USB device state and forensic evidence.
    
    This class serves as the primary data exchange format between scanning 
    engines, risk assessment modules, and UI renderers.
    """
    vendor_id: str
    product_id: str
    serial_number: str
    friendly_name: str
    vendor_name: Optional[str] = None
    product_description: Optional[str] = None
    first_connect: Optional[datetime] = None
    last_connect: Optional[datetime] = None
    size: Optional[str] = None
    version: Optional[str] = None
    device_path: Optional[str] = None
    drive_letter: Optional[str] = None
    file_system: Optional[str] = None
    device_class: Optional[str] = None
    hash: Optional[str] = None
    device_type: Optional[str] = None
    network_info: Optional[Dict[str, Any]] = None
    is_bootable: Optional[bool] = None
    last_removed: Optional[datetime] = None
    properties: Dict[str, Any] = field(default_factory=dict)
    risk_level: Optional[str] = None
    device_fingerprint: Optional[str] = None
    
    # Rule engine matches populated after scan
    rule_matches: List[Any] = field(default_factory=list)
    
    # Feature modules - populated by scanning engines
    anomaly_alerts: List[str] = field(default_factory=list)
    file_forensics: List[Dict[str, Any]] = field(default_factory=list)
    payload_alerts: List[Dict[str, Any]] = field(default_factory=list)
    process_alerts: List[Dict[str, Any]] = field(default_factory=list)
    memory_alerts: List[Dict[str, Any]] = field(default_factory=list)
    network_alerts: List[Dict[str, Any]] = field(default_factory=list)
    network_exfil: List[str] = field(default_factory=list)
    evidence_hash: Optional[str] = None
    case_id: Optional[str] = None
    spoof_alerts: List[str] = field(default_factory=list)
