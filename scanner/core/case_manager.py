"""
AegisUSB Core: Forensic Case Management.

Provides high-performance, persistent storage for forensic evidence and
scan history using a local SQLite database.
"""
import sqlite3
import logging
from contextlib import closing
from datetime import datetime, timezone
from typing import List
from .device import USBDevice
from .risk import RiskEngine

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

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.DB_FILE, timeout=10.0)

    def _init_db(self):
        """Build a relational evidence database for sub-second forensic querying."""
        try:
            with closing(self._connect()) as conn:
                with conn:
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
                    conn.execute(
                        "CREATE UNIQUE INDEX IF NOT EXISTS idx_artifact_unique "
                        "ON forensic_artifacts(device_serial, path, sha256)"
                    )
        except sqlite3.Error as e:
            log.error("Database Initialization Failure: %s", e)
            raise

    def record_scan(self, devices: List[USBDevice]):
        """Index all scan metadata and artifacts into the forensic database with atomic batching."""
        try:
            with closing(self._connect()) as conn:
                with conn:
                    now = datetime.now(timezone.utc).isoformat()

                    for d in devices:
                        risk_score = RiskEngine.calculate_score(d)
                        conn.execute("""
                            INSERT INTO devices (
                                serial, vid, pid, vendor_name, friendly_name,
                                first_seen, last_seen, risk_score
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(serial) DO UPDATE SET
                                vid = COALESCE(NULLIF(excluded.vid, '0000'), devices.vid),
                                pid = COALESCE(NULLIF(excluded.pid, '0000'), devices.pid),
                                vendor_name = COALESCE(excluded.vendor_name, devices.vendor_name),
                                friendly_name = COALESCE(excluded.friendly_name, devices.friendly_name),
                                last_seen = excluded.last_seen,
                                risk_score = excluded.risk_score""",
                            (
                                d.serial_number,
                                d.vendor_id,
                                d.product_id,
                                d.vendor_name,
                                d.friendly_name,
                                now,
                                now,
                                risk_score,
                            ),
                        )

                        if d.file_forensics:
                            artifacts = [
                                (
                                    d.serial_number,
                                    r["filename"],
                                    r["path"],
                                    r.get("sha256", ""),
                                    1,
                                    now,
                                )
                                for r in d.file_forensics
                                if r.get("suspicious")
                            ]

                            if artifacts:
                                conn.executemany("""
                                    INSERT OR IGNORE INTO forensic_artifacts
                                    (device_serial, filename, path, sha256, suspicious, timestamp)
                                    VALUES (?, ?, ?, ?, ?, ?)""",
                                    artifacts,
                                )

                log.info("Forensic Case Hub: %d device records batch-indexed.", len(devices))
        except sqlite3.Error as e:
            log.error("Database Transaction Failure: %s", e)
