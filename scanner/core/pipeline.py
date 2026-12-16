"""
AegisUSB Core: Scan Orchestration Pipeline.

Implements a high-performance, asynchronous execution engine that runs multiple
forensic scanning engines in parallel across detected hardware.
"""
import asyncio
import inspect
import logging
from typing import List, Any
from .device import USBDevice

log = logging.getLogger("scanner")


class ScanPipeline:
    """
    Asynchronous forensic orchestration engine.

    Wraps multiple scanning engines and executes them in dependency-safe stages
    across detected devices, handling both async and sync execution contexts.
    """

    def __init__(self, engines: List[Any]):
        self.engines = engines

    def _partition_stages(self) -> List[List[Any]]:
        """Group engines into ordered stages so dependent engines see prior outputs."""
        primary: List[Any] = []
        memory_stage: List[Any] = []
        rule_stage: List[Any] = []

        for engine in self.engines:
            cls_name = engine.__class__.__name__
            if cls_name == "MemoryForensicsEngine":
                memory_stage.append(engine)
            elif cls_name == "ThreatRuleEngine":
                rule_stage.append(engine)
            else:
                primary.append(engine)

        return [stage for stage in (primary, memory_stage, rule_stage) if stage]

    async def execute(self, devices: List[USBDevice]) -> List[USBDevice]:
        """Asynchronously orchestrate all forensic engines across all devices."""
        if not devices:
            return []

        stages = self._partition_stages()
        log.info(
            "Pipeline initialized: Orchestrating %d forensic engines across %d stage(s)...",
            len(self.engines),
            len(stages),
        )

        for device in devices:
            for stage in stages:
                tasks = []
                for engine in stage:
                    async_fn = getattr(engine, "async_scan", None)
                    if inspect.iscoroutinefunction(async_fn):
                        tasks.append(self._run_async_engine(engine, async_fn, device))
                    else:
                        tasks.append(asyncio.to_thread(self._run_sync_engine, engine, device))

                await asyncio.gather(*tasks)

        return devices

    async def _run_async_engine(self, engine: Any, async_fn: Any, device: USBDevice) -> None:
        """Safe async executor for engines implementing async_scan."""
        try:
            await async_fn(device)
        except Exception as e:
            log.error(
                "Engine %s Critical Failure on %s: %s",
                engine.__class__.__name__,
                device.serial_number,
                e,
            )

    def _run_sync_engine(self, engine: Any, device: USBDevice) -> None:
        """Safe thread-executor for unified forensic processors."""
        try:
            if hasattr(engine, "process"):
                engine.process(device)
            else:
                log.warning(
                    "Engine %s does not implement the Unified Processor Interface.",
                    engine.__class__.__name__,
                )
        except Exception as e:
            log.error(
                "Engine %s Critical Failure on %s: %s",
                engine.__class__.__name__,
                device.serial_number,
                e,
            )
