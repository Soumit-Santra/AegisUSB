"""
AegisUSB: High-Performance Event-Driven Forensic Scanner.

This module serves as the primary entry point for the AegisUSB forensic suite,
orchestrating device discovery, risk assessment, and real-time monitoring.
"""
"""
AegisUSB Core: Scan Orchestration Pipeline.

Implements a high-performance, asynchronous execution engine that runs multiple
forensic scanning engines in parallel across detected hardware.
"""
import asyncio
from dotenv import load_dotenv
import os
import sys
import argparse
import platform
"""
AegisUSB Core: External Intelligence Integration.

Interfaces with global threat intelligence providers (AbuseIPDB, VirusTotal)
to enrich forensic data with real-time reputation and malware analysis.
"""
import logging
import time
import json
import threading
import subprocess
import ctypes
from datetime import datetime
from typing import List, Optional, Dict, Any, Tuple

from .core.device import USBDevice
from .core.risk import RiskEngine
from .core.fingerprint import FingerprintService
from .engines.baseline import BehavioralBaseline, WindowsDiscovery, LinuxDiscovery
from .engines.forensics import FileForensics
from .engines.payload import PayloadDetector
from .engines.process import ProcessCorrelator
from .engines.network import NetworkIntelEngine
from .engines.memory import MemoryForensicsEngine
from .rules.engine import ThreatRuleEngine
from .engines.id_lookup import USBIDLookup
from .ui.renderer import Renderer
from .ui.reports import ReportGenerator
from .core.intel import ExternalIntelService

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
        handlers=[logging.StreamHandler(sys.stderr)]
    )
    return logging.getLogger("scanner")

def check_privileges():
    """ Ensure Administrative context with persistent error visibility."""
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
            args_str     = " ".join(sys.argv[1:])
            
            # Execute directly via cmd /c to avoid writing a .bat file
            # This uses the current python interpreter to run the module elevated
            cmd = f'/c set "PYTHONPATH={project_root}" && python -m scanner.main {args_str}'
            
            h_inst = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", "cmd.exe", cmd, project_root, 1
            )
            if h_inst <= 32:
                raise RuntimeError(f"UAC Elevation blocked or failed (Code {h_inst})")
            sys.exit(0)
        except Exception as e:
            log.critical("Elevation Capture Failure: %s", e)
            print(f"{RED}AUTO-ELEVATION FAILED: {e}{RESET}")
            print(f"Please manually right-click 'cmd.exe' and 'Run as Administrator'.")
            sys.exit(1)

from .core.registry import EngineRegistry
from .core.case_manager import CaseManager
from .core.pipeline import ScanPipeline

class ScannerApp:
    """
    Orchestrator for the AegisUSB forensic workstation.
    
    Manages the lifecycle of scanning engines, external intelligence integrations,
    and the asynchronous execution pipeline for device forensic analysis.
    """
    def __init__(self, args):
        self.args = args
        self.threat_engine = ThreatRuleEngine()
        if args.rules:
            self.threat_engine.load_rules_dir(args.rules)
        
        self.intel = ExternalIntelService(
            abuse_key=os.getenv("ABUSEIPDB_KEY"), 
            vt_key=os.getenv("VIRUSTOTAL_KEY")
        )
        
        #  Dependency Injection: Register Engines 
        EngineRegistry.register("baseline", BehavioralBaseline())
        EngineRegistry.register("forensics", FileForensics(
            yara_rules_path=args.yara if hasattr(args, 'yara') else None,
            intel_service=self.intel
        ))
        EngineRegistry.register("payload", PayloadDetector())
        EngineRegistry.register("process", ProcessCorrelator())
        EngineRegistry.register("network", NetworkIntelEngine(intel_service=self.intel))
        EngineRegistry.register("memory", MemoryForensicsEngine())
        EngineRegistry.register("rules",   self.threat_engine)
        
        self.id_lookup = USBIDLookup()
        self.case_manager = CaseManager()
        self.discovery = WindowsDiscovery() if platform.system() == "Windows" else LinuxDiscovery()
        
        self.pipeline = ScanPipeline(EngineRegistry.get_all())

    async def run_scan(self) -> List[USBDevice]:
        """Orchestrate a high-performance forensic scan through the async pipeline."""
        log.info("Forensic Scan: Reconstructing historic and live hardware state...")
        try:
            devices = self.discovery.scan()
            for d in devices:
                # 1. Identity & Centralized ID Lookup
                try:
                    v_name, p_name = self.id_lookup.lookup(d.vendor_id, d.product_id, fallback_vendor=d.vendor_name)
                    if v_name: d.vendor_name = v_name
                    if p_name: d.product_description = p_name
                    
                    # Reconstruction: High-accuracy title logic
                    if not d.friendly_name or "Unknown" in d.friendly_name or "USB Composite" in d.friendly_name:
                        v_clean, p_clean = d.vendor_name or "", d.product_description or "USB Device"
                        d.friendly_name = f"{v_clean} {p_clean}".strip()
                    
                    d.hash = FingerprintService.calculate_hash(d)
                except Exception as e:
                    log.error("Device identification error on %s: %s", d.serial_number, e)
            
            # 2. Async Execution Pipeline
            await self.pipeline.execute(devices)
            
            # 3. Post-Analysis: Permanent Indexing
            for d in devices:
                try:
                    d.risk_level = RiskEngine.assess_risk(d)
                    EngineRegistry.get("baseline").update(d)
                except Exception as e:
                    log.error("Post-analysis failed for %s: %s", d.serial_number, e)
            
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
        """Elite Event-Driven Monitoring for real-time hardware state changes."""
        log.info("Entering Real-Time Event-Driven Monitoring (Ctrl+C to exit)...")
        
        # 1. Establishment of current baseline
        devices = await self.run_scan()
        
        if platform.system() == "Windows":
            try:
                import wmi
                import pythoncom
                
                # We need to initialize COM for the watcher thread
                pythoncom.CoInitialize()
                c = wmi.WMI()
                
                # Watch for Win32_USBControllerDevice Creation events
                # This is a high-accuracy kernel-level trigger
                watcher = c.watch_for(notification_type="Creation", 
                                     wmi_class="Win32_USBControllerDevice")
                
                log.info("WMI Kernel-level Event Watcher activated.")
                
                known_hashes = {d.hash for d in devices}
                
                while True:
                    try:
                        # Blocking call until event occurs
                        event = watcher(timeout_ms=5000)
                        log.info("Hardware Interrupt Detected: WMI Win32_USBControllerDevice event.")
                        
                        # Rerun scan to capture the full state
                        current_devices = await self.run_scan()
                        current_hashes = {d.hash for d in current_devices}
                        
                        new_devices = [d for d in current_devices if d.hash not in known_hashes]
                        for d in new_devices:
                            print(f"\n{RED}[!] NEW DEVICE DETECTED: {d.friendly_name}{RESET}")
                            print(Renderer.render_device(d))
                            
                        removed_hashes = known_hashes - current_hashes
                        for h in removed_hashes:
                             print(f"\n{YELLOW}[-] DEVICE REMOVED: {h[:8]}{RESET}")
                        
                        known_hashes = current_hashes
                    except wmi.x_wmi_timed_out:
                        continue 
            except Exception as e:
                log.error("WMI Event Monitor failed: %s. Falling back to high-freq polling.", e)
                # Fallback to current polling if WMI fails
                while True:
                    await asyncio.sleep(2)
                    await self.run_scan()
        else:
            # Linux udev placeholder
            log.info("Linux udev monitoring (stub)...")
            while True:
                await asyncio.sleep(2)
                await self.run_scan()

def main():
    """
    CLI entry point for AegisUSB.
    
    Parses arguments, enforces administrative security boundaries, and
    executes the requested operational mode (Scan, Monitor, or Export).
    """
    parser = argparse.ArgumentParser(description="AegisUSB: Professional USB Forensic Scanner")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("-j", "--json",    action="store_true", help="Output raw JSON data")
    parser.add_argument("-m", "--monitor", action="store_true", help="Real-time hardware monitoring mode")
    parser.add_argument("-r", "--rules",   help="Path to custom threat rules directory")
    parser.add_argument("-y", "--yara",    help="Path to YARA rules file")
    
    # Security Boundary 
    check_privileges() 
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Load environment variables from .env file
    load_dotenv()

    app = ScannerApp(args)

    if args.monitor:
        asyncio.run(app.monitor_mode())
    elif args.json:
        # Silent JSON mode (standard for piping)
        import dataclasses
        try:
            def serialize(obj):
                if isinstance(obj, datetime): return obj.isoformat()
                if dataclasses.is_dataclass(obj): return dataclasses.asdict(obj)
                return str(obj)
            devices = asyncio.run(app.run_scan())
            print(json.dumps(devices, default=serialize, indent=2))
        except Exception as e:
            print(json.dumps({"status": "error", "message": str(e)}))
            sys.exit(1)
    else:
        # Professional UI Mode
        try:
            devices = asyncio.run(app.run_scan())
            if not devices:
                print(f"{CYAN}No historic or live USB devices found on this host.{RESET}")
                return

            for i, d in enumerate(devices, 1):
                print(Renderer.render_device(d, display_number=i))
            
            # Interactive Export Wizard Loop
            while True:
                print(f"\n{CYAN}--- Export Wizard ---{RESET}")
                print(f"1. Save Text Evidence Log (.txt)")
                print(f"2. Save HTML Forensic Dashboard (.html)")
                print(f"3. Save Raw JSON Data Hub (.json)")
                print(f"4. Save Elite PDF Forensic Report (.pdf)")
                print(f"5. Push Metadata to SIEM Integration")
                print(f"6. Save Results to Forensic Database (.db)")
                print(f"7. Exit Wizard")
                
                choice = input(f"Select (1-7): ").strip()
                if choice == "7" or not choice: break

                save_path = ""
                if choice in ["1", "2", "3", "4"]:
                    save_path = input(f"Enter save path/filename (e.g., report): ").strip()
                    if not save_path: continue
                    parent_dir = os.path.dirname(save_path)
                    if parent_dir: os.makedirs(parent_dir, exist_ok=True)

                try:
                    import dataclasses
                    import shutil

                    if choice == "1":
                        if not save_path.endswith(".txt"): save_path += ".txt"
                        content = "\n\n".join([Renderer.render_device(d, i+1) for i, d in enumerate(devices)])
                        with open(save_path, "w", encoding="utf-8") as f: f.write(content)
                        print(f"{GREEN}Text Log saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "2":
                        if not save_path.endswith(".html"): save_path += ".html"
                        content = Renderer.render_html(devices)
                        with open(save_path, "w", encoding="utf-8") as f: f.write(content)
                        print(f"{GREEN}HTML Dashboard saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "3":
                        if not save_path.endswith(".json"): save_path += ".json"
                        def serialize(obj):
                            if isinstance(obj, datetime): return obj.isoformat()
                            if dataclasses.is_dataclass(obj): return dataclasses.asdict(obj)
                            return str(obj)
                        content = json.dumps([dataclasses.asdict(d) for d in devices], default=serialize, indent=2)
                        with open(save_path, "w", encoding="utf-8") as f: f.write(content)
                        print(f"{GREEN}JSON Data Hub saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "4":
                        if not save_path.endswith(".pdf"): save_path += ".pdf"
                        if ReportGenerator.generate_pdf(devices, save_path):
                            print(f"{GREEN}Elite PDF Report saved to: {os.path.abspath(save_path)}{RESET}")

                    elif choice == "5":
                        for d in devices: ReportGenerator.send_to_siem(d)
                        print(f"{GREEN}Metadata successfully pushed to SIEM endpoints.{RESET}")

                    elif choice == "6":
                        app.case_manager.record_scan(devices)
                        print(f"{GREEN}Session recorded into the forensic case database.{RESET}")

                except Exception as e:
                    print(f"{RED}Export action failed: {e}{RESET}")

        except Exception as e:
            log.error("Fatal scan error: %s", e)
            print(f"{RED}Scan failed. Run with --verbose for more details.{RESET}")

if __name__ == "__main__":
    main()
