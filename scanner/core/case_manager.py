"""
AegisUSB Core: Forensic Case Management.

Provides high-performance, persistent storage for forensic evidence and
scan history using a local SQLite database.
"""
import sqlite3
import os
import json
import logging
from datetime import datetime
from typing import List, Dict, Any
from .device import USBDevice

log = logging.getLogger("scanner")

class CaseManager:
    """
    Manager for persistent forensic case evidence.
    
    Handles the initialization, indexing, and batch-recording of USB device
    scans and associated forensic artifacts into a relational database.
    """
    DB_FILE = ".aegisusb_case.db"

    def __init__(self):
        self._init_db()

    def _init_db(self):
        """Build a relational evidence database for sub-second forensic querying."""
        try:
            with sqlite3.connect(self.DB_FILE) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS devices (
                        serial TEXT PRIMARY KEY,
                        vid TEXT, pid TEXT, vendor_name TEXT,
                        friendly_name TEXT, first_seen TIMESTAMP,
                        last_seen TIMESTAMP, risk_score INTEGER
                    )""")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS forensic_artifacts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_serial TEXT,
                        filename TEXT, path TEXT, sha256 TEXT,
                        suspicious BOOLEAN,
                        timestamp TIMESTAMP,
                        FOREIGN KEY(device_serial) REFERENCES devices(serial)
                    )""")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_sha256 ON forensic_artifacts(sha256)")
                conn.commit()
        except sqlite3.Error as e:
            log.error("World-Class Database Initialization Failure: %s", e)
            raise

    def record_scan(self, devices: List[USBDevice]):
        """Index all scan metadata and artifacts into the forensic database with high-performance batching."""
        try:
            with sqlite3.connect(self.DB_FILE) as conn:
                # ATOMIC TRANSACTION START 
                conn.execute("BEGIN TRANSACTION")
                now = datetime.now().isoformat()
                
                for d in devices:
                    # 1. Update Device Master Table
                    conn.execute("""
                        INSERT INTO devices (serial, vid, pid, vendor_name, friendly_name, first_seen, last_seen)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(serial) DO UPDATE SET last_seen = ?""",
                        (d.serial_number, d.vendor_id, d.product_id, 
                         d.vendor_name, d.friendly_name, now, now, now))
                    
                    # 2. Batch-Archive Suspicious Forensic Artifacts
                    if d.file_forensics:
                        artifacts = []
                        for r in d.file_forensics:
                            if r.get("suspicious"):
                                artifacts.append((d.serial_number, r["filename"], r["path"], r["sha256"], 1, now))
                        
                        if artifacts:
                            conn.executemany("""
                                INSERT INTO forensic_artifacts (device_serial, filename, path, sha256, suspicious, timestamp)
                                VALUES (?, ?, ?, ?, ?, ?)""", artifacts)
                
                conn.commit()
                # ATOMIC TRANSACTION COMPLETE 
                log.info("Forensic Case Hub: %d device records batch-indexed.", len(devices))
        except sqlite3.Error as e:
            log.error("World-Class Database Transaction Failure: %s", e)
