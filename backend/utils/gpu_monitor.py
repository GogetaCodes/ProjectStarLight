"""
GPU monitoring utilities for real-time hardware status reporting.
Integrates py3nvml for NVIDIA GPU metrics.
"""
import logging
import time
from typing import Optional, Dict, Any
from datetime import datetime, timezone

try:
    import pynvml
    PYNVML_AVAILABLE = True
except ImportError:
    PYNVML_AVAILABLE = False

logger = logging.getLogger(__name__)


class GPUMonitor:
    """Monitor NVIDIA GPU status and performance metrics."""

    def __init__(self):
        self.initialized = False
        self.gpu_count = 0
        self.handles = []

        if PYNVML_AVAILABLE:
            self._initialize_nvml()

    def _initialize_nvml(self) -> None:
        """Initialize NVIDIA Management Library."""
        try:
            pynvml.nvmlInit()
            self.gpu_count = pynvml.nvmlDeviceGetCount()
            self.handles = [pynvml.nvmlDeviceGetHandleByIndex(i) for i in range(self.gpu_count)]
            self.initialized = True
            logger.info(f"GPU Monitor initialized: {self.gpu_count} GPU(s) detected")
        except Exception as e:
            logger.warning(f"Failed to initialize NVIDIA Management Library: {e}")
            self.initialized = False

    def get_gpu_status(self, device_id: int = 0) -> Dict[str, Any]:
        """Get comprehensive GPU status for specified device."""
        if not self.initialized or device_id >= self.gpu_count:
            return self._get_cpu_fallback_status()

        try:
            handle = self.handles[device_id]

            # Get device info
            name = pynvml.nvmlDeviceGetName(handle)
            memory_info = pynvml.nvmlDeviceGetMemoryInfo(handle)
            gpu_util = pynvml.nvmlDeviceGetUtilizationRates(handle)
            temperature = pynvml.nvmlDeviceGetTemperature(handle, 0)

            # Get power draw (if available)
            try:
                power_draw = pynvml.nvmlDeviceGetPowerUsage(handle) / 1000.0  # W
                power_limit = pynvml.nvmlDeviceGetPowerManagementLimit(handle) / 1000.0
            except pynvml.NVMLError:
                power_draw = None
                power_limit = None

            # Calculate status indicator
            status = "Healthy"
            if gpu_util.gpu > 90:
                status = "High Load"
            if temperature > 80:
                status = "Throttling"

            return {
                "available": True,
                "device_id": device_id,
                "name": name.decode("utf-8") if isinstance(name, bytes) else name,
                "memory": {
                    "total_mb": memory_info.total / (1024**2),
                    "used_mb": memory_info.used / (1024**2),
                    "free_mb": memory_info.free / (1024**2),
                    "utilized_percent": (memory_info.used / memory_info.total) * 100,
                },
                "utilization": {
                    "gpu_percent": gpu_util.gpu,
                    "memory_percent": gpu_util.memory,
                },
                "temperature_celsius": temperature,
                "power": {
                    "draw_watts": power_draw,
                    "limit_watts": power_limit,
                },
                "status": status,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        except Exception as e:
            logger.warning(f"Failed to get GPU status for device {device_id}: {e}")
            return self._get_cpu_fallback_status()

    def _get_cpu_fallback_status(self) -> Dict[str, Any]:
        """Get fallback status when GPU is unavailable."""
        return {
            "available": False,
            "device_id": None,
            "name": "CPU (No GPU)",
            "memory": {
                "total_mb": None,
                "used_mb": None,
                "free_mb": None,
                "utilized_percent": None,
            },
            "utilization": {
                "gpu_percent": 0,
                "memory_percent": 0,
            },
            "temperature_celsius": None,
            "power": {
                "draw_watts": None,
                "limit_watts": None,
            },
            "status": "CPU Only",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def get_all_gpu_status(self) -> Dict[int, Dict[str, Any]]:
        """Get status for all available GPUs."""
        if not self.initialized:
            return {0: self._get_cpu_fallback_status()}

        return {i: self.get_gpu_status(i) for i in range(self.gpu_count)}

    def shutdown(self) -> None:
        """Cleanup NVIDIA Management Library."""
        if self.initialized:
            try:
                pynvml.nvmlShutdown()
            except Exception:
                pass


# Global GPU monitor instance
_gpu_monitor: Optional[GPUMonitor] = None


def get_gpu_monitor() -> GPUMonitor:
    """Get or create global GPU monitor instance."""
    global _gpu_monitor
    if _gpu_monitor is None:
        _gpu_monitor = GPUMonitor()
    return _gpu_monitor


def shutdown_gpu_monitor() -> None:
    """Shutdown global GPU monitor."""
    global _gpu_monitor
    if _gpu_monitor:
        _gpu_monitor.shutdown()
