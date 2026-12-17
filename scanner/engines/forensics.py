"""
AegisUSB Engines: File Forensics and Artifact Analysis.

Provides deep disk-level inspection of USB storage devices, including hashing,
YARA scanning, entropy calculation, and artifact quarantine.
"""
import os
import hashlib
import logging
import math
from datetime import datetime, timezone
from typing import List, Dict, Optional, Tuple, Any
from concurrent.futures import ThreadPoolExecutor
from ..core.device import USBDevice
from .deep_inspect import analyze_pe_file, inspect_iso_container, inspect_office_macros

log = logging.getLogger("scanner")

class FileForensics:
    """
    Forensic engine for file-level artifact analysis.
    
    Performs multi-threaded inspection of device files to identify malicious
    indicators through signature matching, behavioral heuristics, and external
    intelligence.
    """
    MAX_FILE_SIZE_BYTES  = 512 * 1024 * 1024   # 512 MB
    PARTIAL_HASH_BYTES   = 4   * 1024 * 1024   # 4 MB
    SUSPICIOUS_EXTENSIONS = {
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jar",
        ".py", ".sh", ".elf", ".scr", ".pif", ".com", ".hta", ".wsf",
        ".lnk", ".inf",
    }
    AUTORUN_NAMES = {"autorun.inf", "autorun.ini", "desktop.ini"}
    MAX_FILES_SCANNED = 2000

    def __init__(
        self,
        yara_rules_path: Optional[str] = None,
        intel_service=None,
        quarantine_dir: Optional[str] = None,
    ):
        self._intel = intel_service
        self._yara_rules = None
        self.quarantine_dir = quarantine_dir
        if yara_rules_path:
            try:
                import yara
                self._yara_rules = yara.compile(filepath=yara_rules_path)
            except Exception as e:
                log.warning("YARA rules failed to load from %s: %s", yara_rules_path, e)
                log.warning("YARA scanning will be DISABLED for this session.")

    def _hash_file(self, path: str) -> Tuple[str, bool]:
        h, partial = hashlib.sha256(), False
        try:
            fsize = os.path.getsize(path)
            limit = self.PARTIAL_HASH_BYTES if fsize > self.MAX_FILE_SIZE_BYTES else fsize
            if fsize > self.MAX_FILE_SIZE_BYTES: partial = True
            with open(path, "rb") as fh:
                read = 0
                while read < limit:
                    chunk = fh.read(min(65536, limit - read))
                    if not chunk: break
                    h.update(chunk)
                    read += len(chunk)
        except Exception as e:
            log.debug("Failed to hash %s: %s", path, e)
        return h.hexdigest(), partial

    def _yara_scan(self, path: str) -> List[str]:
        if not self._yara_rules: return []
        try: return [m.rule for m in self._yara_rules.match(path)]
        except Exception as e: 
            log.debug("YARA scan error on %s: %s", path, e)
            return []

    def _calculate_entropy(self, path: str) -> float:
        """Calculate Shannon entropy of a file to detect encryption/packing."""
        try:
            with open(path, "rb") as f:
                data = f.read(1024 * 1024) # Sample first MB
                if not data: return 0.0
                occurences = [0] * 256
                for byte in data: occurences[byte] += 1
                entropy = 0
                for count in occurences:
                    if count == 0: continue
                    p = count / len(data)
                    entropy -= p * math.log2(p)
                return entropy
        except: return 0.0

    @staticmethod
    def _is_double_extension(filename: str) -> bool:
        parts = filename.split('.')
        if len(parts) < 3: return False
        # If middle part is a common dangerous extension and end part is 'safe'
        dangerous = {".exe", ".bat", ".ps1", ".vbs", ".scr", ".pif"}
        return f".{parts[-2].lower()}" in dangerous

    @staticmethod
    def _fmt_size(n: int) -> str:
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if n < 1024: return f"{n:.1f} {unit}"
            n /= 1024
        return f"{n:.1f} PB"

    @staticmethod
    def _normalize_mount_root(entry: str) -> str:
        s = entry.strip()
        if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
            return s.rstrip("\\/") + "\\"
        return s

    def process(self, device: USBDevice) -> None:
        """Perform deep file forensics on the target device."""
        roots: List[str] = []
        if device.drive_letter:
            roots = [
                self._normalize_mount_root(dl)
                for dl in device.drive_letter.split(",")
                if dl.strip()
            ]
        elif device.device_path and not device.device_path.startswith(("/dev", "/sys")):
            roots = [device.device_path]

        roots = [os.path.abspath(r) for r in roots if os.path.exists(r)]
        if not roots:
            return

        all_files: List[Tuple[str, str]] = []
        try:
            for abs_root in roots:
                for dirpath, _, files in os.walk(abs_root):
                    for fname in files:
                        all_files.append((abs_root, os.path.join(dirpath, fname)))
                        if len(all_files) >= self.MAX_FILES_SCANNED:
                            break
                    if len(all_files) >= self.MAX_FILES_SCANNED:
                        break
                if len(all_files) >= self.MAX_FILES_SCANNED:
                    break
        except Exception as e:
            log.error("Forensic Walk Failure on %s: %s", roots, e)
            return

        def _inspect(item: Tuple[str, str]) -> Optional[Dict]:
            abs_root, fpath = item
            try:
                abs_fpath = os.path.abspath(fpath)
                if os.path.commonpath([abs_root, abs_fpath]) != abs_root:
                    log.warning("SECURITY: Blocked path traversal attempt to %s", fpath)
                    return None
            except Exception as e:
                log.debug("Path validation failed for %s: %s", fpath, e)
                return None

            fname = os.path.basename(fpath)
            ext = os.path.splitext(fname)[1].lower()
            try:
                stat = os.stat(fpath)
                if stat.st_size > 10 * 1024**3:
                    return None

                mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                sha256, partial = self._hash_file(fpath)
                yara_hits = self._yara_scan(fpath)
                entropy = self._calculate_entropy(fpath)
                double_ext = self._is_double_extension(fname)
                is_hidden = fname.startswith(".") or bool(getattr(stat, "st_file_attributes", 0) & 0x2)

                intel_report = None
                if self._intel and sha256:
                    intel_report = self._intel.check_hash(sha256)

                magic_hits: List[str] = []
                try:
                    with open(fpath, "rb") as mfh:
                        raw_hdr = mfh.read(2048)
                    hdr_lo = raw_hdr.lower()
                    wide_lo = raw_hdr.decode("utf-16le", errors="ignore").lower()
                    for magic, label in [
                        (b"MZ", "PE executable"),
                        (b"\x7fELF", "ELF binary"),
                        (b"PK\x03\x04", "ZIP/Office archive"),
                        (b"UPX!", "UPX Packed Binary"),
                    ]:
                        if magic in raw_hdr:
                            magic_hits.append(label)
                    for magic, label in [
                        (b"[autorun]", "AutoRun"),
                        (b"powershell", "PowerShell"),
                        (b"iex(", "IEX"),
                        (b"downloadstring", "DownloadString"),
                        (b"encodedcommand", "EncodedCommand"),
                        (b"base64", "Base64 Decoder"),
                        (b"char(", "Char Obfuscation"),
                        (b"eval(", "Eval Context"),
                    ]:
                        m_txt = magic.decode("latin-1")
                        if magic in hdr_lo or m_txt in wide_lo:
                            magic_hits.append(f"Obfuscation: {label}")
                except Exception as e:
                    log.debug("Header read error on %s: %s", fpath, e)

                # Inspect NTFS Zone.Identifier ADS if present on Windows
                zone_info = None
                if os.name == "nt":
                    try:
                        with open(f"{fpath}:Zone.Identifier", "r", encoding="utf-8", errors="ignore") as zf:
                            zone_info = zf.read(512).strip()
                    except OSError:
                        pass

                # Deep PE, Macro, and ISO container inspection
                pe_info = analyze_pe_file(fpath) if "PE executable" in magic_hits or ext in (".exe", ".dll", ".scr") else None
                macro_hits = inspect_office_macros(fpath)
                iso_hits = inspect_iso_container(fpath)

                suspicious = (
                    ext in self.SUSPICIOUS_EXTENSIONS
                    or fname.lower() in self.AUTORUN_NAMES
                    or bool(yara_hits)
                    or entropy > 7.5
                    or double_ext
                    or is_hidden
                    or bool(intel_report)
                    or bool(magic_hits)
                    or bool(macro_hits)
                    or bool(iso_hits)
                    or bool(pe_info and pe_info.get("suspicious_imports"))
                )

                return {
                    "filename": fname,
                    "path": fpath,
                    "extension": ext,
                    "size_bytes": stat.st_size,
                    "size_human": self._fmt_size(stat.st_size),
                    "sha256": sha256,
                    "sha256_partial": partial,
                    "mtime": mtime,
                    "suspicious": suspicious,
                    "yara_hits": yara_hits,
                    "magic_hits": magic_hits,
                    "macro_hits": macro_hits,
                    "iso_hits": iso_hits,
                    "pe_info": pe_info,
                    "entropy": round(entropy, 2),
                    "double_extension": double_ext,
                    "is_hidden": is_hidden,
                    "zone_identifier": zone_info,
                    "intel_report": intel_report,
                }
            except Exception as e:
                log.debug("File stat failure on %s: %s", fpath, e)
                return None

        records: List[Dict] = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            try:
                for result in pool.map(_inspect, all_files, timeout=30):
                    if result:
                        records.append(result)
                        if result["suspicious"]:
                            self._quarantine_artifact(result)
            except Exception as e:
                log.error("Forensic pool error: %s", e)
        records.sort(key=lambda r: (not r["suspicious"], -r["size_bytes"]))
        device.file_forensics = records

    def _quarantine_artifact(self, record: Dict):
        """
        Securely preserve evidence into a non-executable quarantine container.
        Uses AES-256 encrypted ZIP (password 'infected') when pyzipper is installed,
        or falls back to an inert .quar copy alongside a .meta.json sidecar.
        """
        sha256 = record.get("sha256")
        if not sha256:
            return
        base_q = self.quarantine_dir or os.path.join(os.getcwd(), "quarantine")
        q_root = os.path.join(base_q, datetime.now(timezone.utc).strftime("%Y%m%d"))
        try:
            import json
            os.makedirs(q_root, exist_ok=True)
            encrypted_aes = False
            dest = os.path.join(q_root, f"{sha256}.quar")

            try:
                import pyzipper
                zip_dest = os.path.join(q_root, f"{sha256}.zip")
                if not os.path.exists(zip_dest):
                    with pyzipper.AESZipFile(
                        zip_dest,
                        "w",
                        compression=pyzipper.ZIP_DEFLATED,
                        encryption=pyzipper.WZ_AES,
                    ) as zf:
                        zf.setpassword(b"infected")
                        zf.write(record["path"], arcname=record["filename"])
                dest = zip_dest
                encrypted_aes = True
            except ImportError:
                import shutil
                if not os.path.exists(dest):
                    shutil.copy2(record["path"], dest)

            meta_path = dest + ".meta.json"
            if not os.path.exists(meta_path):
                with open(meta_path, "w", encoding="utf-8") as f:
                    json.dump({
                        "original_path": record["path"],
                        "original_filename": record["filename"],
                        "sha256": sha256,
                        "encrypted_aes256": encrypted_aes,
                        "archive_password_hint": "infected" if encrypted_aes else None,
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "reason": (
                            f"Suspicious extension {record['extension']} or "
                            f"entropy {record.get('entropy')} or Magic/YARA/Macro/ISO hit"
                        ),
                        "yara_hits": record.get("yara_hits", []),
                        "macro_hits": record.get("macro_hits", []),
                        "iso_hits": record.get("iso_hits", []),
                        "pe_info": record.get("pe_info"),
                        "entropy": record.get("entropy"),
                        "double_extension": record.get("double_extension"),
                    }, f, indent=2)
                log.info("Forensic artifact quarantined (%s): %s", "AES-ZIP" if encrypted_aes else "inert", record["filename"])
            record["quarantine_path"] = dest
        except Exception as e:
            log.debug("Quarantine failed for %s: %s", record["filename"], e)
