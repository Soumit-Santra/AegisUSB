"""
AegisUSB Core: Scan Orchestration Pipeline.

Implements a high-performance, asynchronous execution engine that runs multiple
forensic scanning engines in parallel across detected hardware.
"""
import asyncio
import logging
from typing import List, Dict, Any
from .device import USBDevice

log = logging.getLogger("scanner")

class ScanPipeline:
    """
    Asynchronous forensic orchestration engine.
    
    Wraps multiple scanning engines and executes them against a list of devices,
    handling the transition between async and sync execution contexts.
    """
    def __init__(self, engines: List[Any]):
        self.engines = engines

    async def execute(self, devices: List[USBDevice]) -> List[USBDevice]:
        """Asynchronously orchestrate all forensic engines across all devices."""
        if not devices: return []
        
        log.info("Pipeline initialized: Orchestrating %d forensic engines...", len(self.engines))
        
        # We process devices sequentially but their analysis is parallelized internally
        for device in devices:
            tasks = []
            for engine in self.engines:
                # We use asyncio to bridge blocking engines into the async pipeline
                if hasattr(engine, 'async_scan'):
                    tasks.append(engine.async_scan(device))
                else:
                    # Fallback for synchronous engines
                    tasks.append(asyncio.to_thread(self._run_sync_engine, engine, device))
            
            await asyncio.gather(*tasks)
            
        return devices

    def _run_sync_engine(self, engine, device):
        """Safe thread-executor for unified forensic processors."""
        try:
            if hasattr(engine, 'process'):
                engine.process(device)
            else:
                log.warning("Engine %s does not implement the Unified Processor Interface.", 
                            engine.__class__.__name__)
        except Exception as e:
            log.error("Engine %s Critical Failure on %s: %s", 
                      engine.__class__.__name__, 
                      device.serial_number, e)
