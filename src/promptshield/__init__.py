"""promptshield: offline prompt-injection firewall and red-team scanner."""

__version__ = "0.2.1"

from .engine import ScanResult, Signal, scan

__all__ = ["ScanResult", "Signal", "__version__", "scan"]
