"""
AegisUSB: High-Performance Event-Driven Forensic Scanner.

This module serves as the primary entry point for the AegisUSB forensic suite,
orchestrating device discovery, risk assessment, and real-time monitoring.

Author: Soumit Santra
Copyright (c) 2026 Soumit Santra
License: MIT
"""
__author__ = "Soumit Santra"
__copyright__ = "Copyright (c) 2026 Soumit Santra"
__license__ = "MIT"
__version__ = "2.1.0"

import argparse
import asyncio
import ctypes
import dataclasses
import json
import logging
import os
import platform
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import List

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*args, **kwargs):
        return False

# Allow running directly as `python main.py` as well as `python -m scanner.main`
if __package__ in (None, ""):
    _project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _project_root not in sys.path:
        sys.path.insert(0, _project_root)

from scanner.core.case_manager import CaseManager
from scanner.core.custody import ChainOfCustodyManifest, check_read_only_volumes
from scanner.core.device import USBDevice
from scanner.core.fingerprint import FingerprintService
from scanner.core.intel import ExternalIntelService
from scanner.core.pipeline import ScanPipeline
from scanner.core.registry import EngineRegistry
from scanner.core.risk import RiskEngine
from scanner.engines.baseline import BehavioralBaseline, WindowsDiscovery, LinuxDiscovery
from scanner.engines.forensics import FileForensics
from scanner.engines.hid_monitor import create_keystroke_monitor
from scanner.engines.id_lookup import USBIDLookup
from scanner.engines.macos import MacOSDiscovery
from scanner.engines.memory import MemoryForensicsEngine
from scanner.engines.network import NetworkIntelEngine
from scanner.engines.offline import OfflineEvidenceDiscovery
from scanner.engines.payload import PayloadDetector
from scanner.engines.process import ProcessCorrelator
from scanner.rules.engine import ThreatRuleEngine
from scanner.ui.renderer import Renderer
from scanner.ui.reports import ReportGenerator

# Terminal colors for basic UI
RED, GREEN, YELLOW, BLUE, CYAN, MAGENTA, RESET = "\033[91m", "\033[92m", "\033[93m", "\033[94m", "\033[96m", "\033[95m", "\033[0m"

log = logging.getLogger("scanner")


def setup_logging(verbose: bool = False):
    """
    Initialize a structured logging system for forensic observability.

    Args:
        verbose: If True, sets logging level to DEBUG for deep inspection.
    """
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(levelname)s  %(message)s",
        handlers=[logging.StreamHandler(sys.stderr)],
        force=True,
    )
    return logging.getLogger("scanner")


def check_privileges():
    """Ensure Administrative context with persistent error visibility."""
    if platform.system() != "Windows":
        if os.getuid() != 0:
            print(f"{RED}ACCESS DENIED: Root required for forensic operations.{RESET}")
            sys.exit(1)
        return

    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        is_admin = False

    if not is_admin:
        print(f"{YELLOW}AegisUSB: Relaunching in Administrator Mode...{RESET}")
        try:
            project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            cmd_args = subprocess.list2cmdline(["-m", "scanner.main", *sys.argv[1:]])

            h_inst = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, cmd_args, project_root, 1
            )
            if h_inst <= 32:
                raise RuntimeError(f"UAC Elevation blocked or failed (Code {h_inst})")
            sys.exit(0)
        except Exception as e:
            log.critical("Elevation Capture Failure: %s", e)
            print(f"{RED}AUTO-ELEVATION FAILED: {e}{RESET}")
            print("Please manually right-click 'cmd.exe' and 'Run as Administrator'.")
            sys.exit(1)


class ScannerApp:
    """
    Orchestrator for the AegisUSB forensic workstation.

    Manages the lifecycle of scanning engines, external intelligence integrations,
    and the asynchronous execution pipeline for device forensic analysis.
    """
    def __init__(self, args):
        self.args = args
        self.case_dir = os.path.abspath(args.case_dir) if getattr(args, "case_dir", None) else None
        if self.case_dir:
            os.makedirs(self.case_dir, exist_ok=True)

        self.manifest = ChainOfCustodyManifest(
            case_id=getattr(args, "case_id", None),
            examiner=getattr(args, "examiner", None),
            case_dir=self.case_dir,
            read_only_checked=bool(getattr(args, "read_only_check", False)),
        )
        self.manifest_path = (
            os.path.join(self.case_dir, "case_manifest.json") if self.case_dir else None
        )

        self.threat_engine = ThreatRuleEngine()
        if args.rules:
            self.threat_engine.load_rules_dir(args.rules)

        self.intel = ExternalIntelService(
            abuse_key=os.getenv("ABUSEIPDB_KEY"),
            vt_key=os.getenv("VIRUSTOTAL_KEY")
        )

        baseline_file = os.path.join(self.case_dir, "baseline.json") if self.case_dir else None
        quarantine_dir = os.path.join(self.case_dir, "quarantine") if self.case_dir else None
        db_path = os.path.join(self.case_dir, ".aegisusb_case.db") if self.case_dir else None
        offline_dir = getattr(args, "offline", None)

        EngineRegistry._engines.clear()
        # Dependency Injection: Register Engines
        EngineRegistry.register("baseline", BehavioralBaseline(json_file=baseline_file))
        EngineRegistry.register("forensics", FileForensics(
            yara_rules_path=args.yara if hasattr(args, "yara") else None,
            intel_service=self.intel,
            quarantine_dir=quarantine_dir,
        ))
        EngineRegistry.register("payload", PayloadDetector())
        if not offline_dir:
            EngineRegistry.register("process", ProcessCorrelator())
            EngineRegistry.register("network", NetworkIntelEngine(intel_service=self.intel))
            EngineRegistry.register("memory", MemoryForensicsEngine())
        EngineRegistry.register("rules", self.threat_engine)

        self.id_lookup = USBIDLookup()
        self.case_manager = CaseManager(db_path=db_path)
        if offline_dir:
            self.discovery = OfflineEvidenceDiscovery(offline_dir)
        elif platform.system() == "Windows":
            self.discovery = WindowsDiscovery()
        elif platform.system() == "Darwin":
            self.discovery = MacOSDiscovery()
        else:
            self.discovery = LinuxDiscovery()

        self.pipeline = ScanPipeline(EngineRegistry.get_all())

    async def run_scan(self) -> List[USBDevice]:
        """Orchestrate a high-performance forensic scan through the async pipeline."""
        log.info(
            "Forensic Scan [Case %s | Examiner %s]: Reconstructing hardware state...",
            self.manifest.case_id,
            self.manifest.examiner,
        )
        try:
            devices = self.discovery.scan()
            for warn in getattr(self.discovery, "collection_warnings", []):
                self.manifest.add_warning(warn)
            if getattr(self.args, "read_only_check", False):
                for warn in check_read_only_volumes(devices):
                    self.manifest.add_warning(warn)
                    log.warning(warn)

            for d in devices:
                try:
                    d.case_id = self.manifest.case_id
                    v_name, p_name = self.id_lookup.lookup(
                        d.vendor_id, d.product_id, fallback_vendor=d.vendor_name
                    )
                    if v_name:
                        d.vendor_name = v_name
                    if p_name:
                        d.product_description = p_name

                    if not d.friendly_name or "Unknown" in d.friendly_name or "USB Composite" in d.friendly_name:
                        v_clean = d.vendor_name or ""
                        p_clean = d.product_description or "USB Device"
                        d.friendly_name = f"{v_clean} {p_clean}".strip()

                    d.hash = FingerprintService.calculate_hash(d)
                    d.device_fingerprint = FingerprintService.calculate_fingerprint(d)
                except Exception as e:
                    log.error("Device identification error on %s: %s", d.serial_number, e)

            await self.pipeline.execute(devices)

            for d in devices:
                try:
                    d.risk_level = RiskEngine.assess_risk(d)
                    d.evidence_hash = FingerprintService.calculate_evidence_hash(d)
                    for rec in (d.file_forensics or []):
                        qpath = rec.get("quarantine_path")
                        if qpath:
                            self.manifest.add_artifact("quarantine", qpath)
                            self.manifest.add_artifact("quarantine_meta", qpath + ".meta.json")
                    baseline = EngineRegistry.get("baseline")
                    if baseline:
                        baseline.update(d)
                except Exception as e:
                    log.error("Post-analysis failed for %s: %s", d.serial_number, e)

            self.manifest.set_devices(devices)
            if self.manifest_path:
                self.manifest.write(self.manifest_path)

            self._notify_external_systems(devices)
            return devices
        except Exception as e:
            log.critical("Pipeline Orchestration Failure: %s", e, exc_info=True)
            return []

    def _notify_external_systems(self, devices: List[USBDevice]):
        """Silently record high-risk devices into the evidence database."""
        high_risk = [d for d in devices if d.risk_level in ["High", "Critical"]]
        if high_risk:
            log.debug("Evidence Hub: %d high-risk device(s) indexed.", len(high_risk))

    async def monitor_mode(self):
        """Event-Driven Monitoring for real-time hardware state changes."""
        log.info("Entering Real-Time Event-Driven Monitoring (Ctrl+C to exit)...")

        devices = await self.run_scan()
        known_hashes = {d.hash for d in devices}

        def _on_keystroke_burst(info):
            print(
                f"\n{RED}[!] KEYSTROKE INJECTION BURST DETECTED: "
                f"{info['keys_per_sec']} keys/s "
                f"(median {info['median_interval_ms']} ms over {info['keys_sampled']} keys){RESET}"
            )

        hid_monitor = create_keystroke_monitor(on_burst=_on_keystroke_burst)
        if hid_monitor.start():
            log.info("Privacy-Safe HID Keystroke-Burst Detector activated.")

        async def _diff_and_report():
            nonlocal known_hashes
            current_devices = await self.run_scan()
            current_hashes = {d.hash for d in current_devices}

            for d in current_devices:
                if d.hash not in known_hashes:
                    print(f"\n{RED}[!] NEW DEVICE DETECTED: {d.friendly_name}{RESET}")
                    print(Renderer.render_device(d))

            for h in known_hashes - current_hashes:
                print(f"\n{YELLOW}[-] DEVICE REMOVED: {h[:8]}{RESET}")

            known_hashes = current_hashes

        if platform.system() == "Windows":
            loop = asyncio.get_running_loop()
            wmi_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="wmi-watcher")
            try:
                import wmi
                import pythoncom

                def _init_watcher():
                    pythoncom.CoInitialize()
                    c = wmi.WMI()
                    return c.watch_for(
                        notification_type="Creation",
                        wmi_class="Win32_USBControllerDevice",
                    )

                watcher = await loop.run_in_executor(wmi_executor, _init_watcher)
                log.info("WMI Kernel-level Event Watcher activated.")

                while True:
                    try:
                        await loop.run_in_executor(wmi_executor, watcher, 5000)
                        log.info("Hardware Interrupt Detected: WMI Win32_USBControllerDevice event.")
                        await _diff_and_report()
                    except wmi.x_wmi_timed_out:
                        continue
            except Exception as e:
                log.error("WMI Event Monitor failed: %s. Falling back to high-freq polling.", e)
                while True:
                    await asyncio.sleep(2)
                    await _diff_and_report()
            finally:
                hid_monitor.stop()
                wmi_executor.shutdown(wait=False)
        else:
            # Linux: prefer pyudev event monitor if available, else diff polling
            try:
                import pyudev
                loop = asyncio.get_running_loop()
                context = pyudev.Context()
                monitor = pyudev.Monitor.from_netlink(context)
                monitor.filter_by(subsystem="usb")
                log.info("Linux udev kernel-level USB monitor activated.")
                try:
                    while True:
                        dev = await loop.run_in_executor(None, monitor.poll, 5)
                        if dev is not None:
                            log.info("Hardware Event Detected: udev USB %s", dev.action)
                            await _diff_and_report()
                finally:
                    hid_monitor.stop()
            except ImportError:
                if platform.system() == "Darwin":
                    log.info("macOS USB monitoring active (2s diff polling)...")
                else:
                    log.info("Linux USB monitoring active (2s diff polling; install pyudev for netlink events)...")
                try:
                    while True:
                        await asyncio.sleep(2)
                        await _diff_and_report()
                finally:
                    hid_monitor.stop()


def main():
    """
    CLI entry point for AegisUSB.

    Parses arguments, enforces administrative security boundaries, and
    executes the requested operational mode (Scan, Monitor, or Export).
    """
    parser = argparse.ArgumentParser(
        description="AegisUSB: Professional USB Forensic Scanner",
        epilog="Author: Soumit Santra | License: MIT",
    )
    parser.add_argument("--version", action="version", version=f"AegisUSB v{__version__} (Author: {__author__})")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("-j", "--json", action="store_true", help="Output raw JSON data")
    parser.add_argument("-m", "--monitor", action="store_true", help="Real-time hardware monitoring mode")
    parser.add_argument("-r", "--rules", help="Path to custom threat rules directory")
    parser.add_argument("-y", "--yara", help="Path to YARA rules file")
    parser.add_argument("--case-dir", help="Isolated examiner output directory for DB, quarantine, and manifest")
    parser.add_argument("--case-id", help="Explicit forensic Case ID (auto-generated UTC ID if omitted)")
    parser.add_argument("--examiner", help="Examiner name recorded in Chain-of-Custody metadata")
    parser.add_argument("--read-only-check", action="store_true", help="Warn if mounted target USB volumes are writable")
    parser.add_argument("--offline", metavar="EVIDENCE_DIR", help="Analyze offline hives, EVTX, SetupAPI logs, and disk images")

    args = parser.parse_args()
    setup_logging(verbose=args.verbose)

    # Security Boundary (skip elevation when analyzing acquired offline evidence)
    if not args.offline:
        check_privileges()

    # Load environment variables from .env file
    load_dotenv()

    app = ScannerApp(args)

    if args.monitor:
        asyncio.run(app.monitor_mode())
    elif args.json:
        try:
            def serialize(obj):
                if isinstance(obj, datetime):
                    return obj.isoformat()
                if dataclasses.is_dataclass(obj):
                    return dataclasses.asdict(obj)
                return str(obj)
            devices = asyncio.run(app.run_scan())
            print(json.dumps(devices, default=serialize, indent=2))
        except Exception as e:
            print(json.dumps({"status": "error", "message": str(e)}))
            sys.exit(1)
    else:
        try:
            devices = asyncio.run(app.run_scan())
            if not devices:
                print(f"{CYAN}No historic or live USB devices found on this host.{RESET}")
                return

            for i, d in enumerate(devices, 1):
                print(Renderer.render_device(d, display_number=i))

            if app.manifest.collection_warnings:
                print(f"\n{YELLOW}--- Collection Warnings ---{RESET}")
                for warn in app.manifest.collection_warnings:
                    print(f"{YELLOW}[!] {warn}{RESET}")

            while True:
                print(f"\n{CYAN}--- Export Wizard ---{RESET}")
                print("1. Save Text Evidence Log (.txt)")
                print("2. Save HTML Forensic Dashboard (.html)")
                print("3. Save Raw JSON Data Hub (.json)")
                print("4. Save Elite PDF Forensic Report (.pdf)")
                print("5. Push Metadata to SIEM Integration")
                print("6. Save Results to Forensic Database (.db)")
                print("7. Save Chain-of-Custody Manifest (.json)")
                print("8. Exit Wizard")

                choice = input("Select (1-8): ").strip()
                if choice == "8" or not choice:
                    break

                save_path = ""
                if choice in ["1", "2", "3", "4", "7"]:
                    default_hint = "case_manifest" if choice == "7" else "report"
                    save_path = input(f"Enter save path/filename (e.g., {default_hint}): ").strip()
                    if not save_path:
                        continue
                    if app.case_dir and not os.path.isabs(save_path):
                        save_path = os.path.join(app.case_dir, save_path)
                    parent_dir = os.path.dirname(save_path)
                    if parent_dir:
                        os.makedirs(parent_dir, exist_ok=True)

                try:
                    if choice == "1":
                        if not save_path.endswith(".txt"):
                            save_path += ".txt"
                        content = "\n\n".join([Renderer.render_device(d, i + 1) for i, d in enumerate(devices)])
                        with open(save_path, "w", encoding="utf-8") as f:
                            f.write(content)
                        app.manifest.add_artifact("txt_report", save_path)
                        print(f"{GREEN}Text Log saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "2":
                        if not save_path.endswith(".html"):
                            save_path += ".html"
                        content = Renderer.render_html(
                            devices,
                            case_id=app.manifest.case_id,
                            examiner=app.manifest.examiner,
                            collection_warnings=app.manifest.collection_warnings,
                        )
                        with open(save_path, "w", encoding="utf-8") as f:
                            f.write(content)
                        app.manifest.add_artifact("html_report", save_path)
                        print(f"{GREEN}HTML Dashboard saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "3":
                        if not save_path.endswith(".json"):
                            save_path += ".json"
                        def serialize(obj):
                            if isinstance(obj, datetime):
                                return obj.isoformat()
                            if dataclasses.is_dataclass(obj):
                                return dataclasses.asdict(obj)
                            return str(obj)
                        content = json.dumps([dataclasses.asdict(d) for d in devices], default=serialize, indent=2)
                        with open(save_path, "w", encoding="utf-8") as f:
                            f.write(content)
                        app.manifest.add_artifact("json_report", save_path)
                        print(f"{GREEN}JSON Data Hub saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "4":
                        if not save_path.endswith(".pdf"):
                            save_path += ".pdf"
                        if ReportGenerator.generate_pdf(
                            devices,
                            save_path,
                            case_id=app.manifest.case_id,
                            examiner=app.manifest.examiner,
                            collection_warnings=app.manifest.collection_warnings,
                        ):
                            app.manifest.add_artifact("pdf_report", save_path)
                            print(f"{GREEN}Elite PDF Report saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "5":
                        for d in devices:
                            ReportGenerator.send_to_siem(d)
                        print(f"{GREEN}Metadata processed for SIEM integration.{RESET}")

                    elif choice == "6":
                        app.case_manager.record_scan(
                            devices,
                            case_id=app.manifest.case_id,
                            examiner=app.manifest.examiner,
                            started_utc=app.manifest.scan_started_utc,
                            manifest_path=app.manifest_path,
                        )
                        app.manifest.add_artifact("sqlite_db", app.case_manager.db_file)
                        print(f"{GREEN}Session recorded into the forensic case database.{RESET}")

                    elif choice == "7":
                        if not save_path.endswith(".json"):
                            save_path += ".json"
                        out_manifest = app.manifest.write(save_path)
                        print(f"{GREEN}Chain-of-Custody Manifest saved to: {out_manifest}{RESET}")

                    if app.manifest_path and choice in ["1", "2", "3", "4", "6"]:
                        app.manifest.write(app.manifest_path)

                except Exception as e:
                    print(f"{RED}Export action failed: {e}{RESET}")

        except Exception as e:
            log.error("Fatal scan error: %s", e)
            print(f"{RED}Scan failed. Run with --verbose for more details.{RESET}")


if __name__ == "__main__":
    main()
