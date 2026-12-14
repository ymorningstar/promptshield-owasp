"""promptshield: offline prompt-injection firewall and red-team scanner."""

__version__ = "0.1.0"

from .engine import ScanResult, Signal, scan  # noqa: E402

__all__ = ["ScanResult", "Signal", "scan", "__version__"]
