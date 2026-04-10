"""
AegisUSB Core: Engine Dependency Registry.

Provides a centralized location for registering and retrieving forensic
scanning engines, facilitating loose coupling and dependency injection.
"""
import logging
from typing import Dict, Any, List, Optional

log = logging.getLogger("scanner")

class EngineRegistry:
    """
    Registry for dynamic forensic engine management.
    
    Acts as a service locator where engines can be registered at startup
    and retrieved by the scanning pipeline or other system components.
    """
    _engines: Dict[str, Any] = {}

    @classmethod
    def register(cls, name: str, engine_instance: Any):
        """Register a forensic engine into the global workstation context."""
        cls._engines[name] = engine_instance
        log.info("Engine Registry: Successfully loaded module '%s' (%s)", 
                 name, engine_instance.__class__.__name__)

    @classmethod
    def get_all(cls) -> List[Any]:
        """Retrieve all active forensic engines for the pipeline."""
        return list(cls._engines.values())

    @classmethod
    def get(cls, name: str) -> Optional[Any]:
        """Retrieve a specific engine by name."""
        return cls._engines.get(name)
