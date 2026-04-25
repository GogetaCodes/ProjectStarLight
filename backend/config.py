"""
Configuration management for AI Firewall backend.
Handles GPU detection, database setup, API config.
"""
import os
import logging
from typing import Optional
from pydantic_settings import BaseSettings


logger = logging.getLogger(__name__)


def _hydrate_secret_files() -> None:
    """Populate env vars from Docker secret files when present.

    Docker Compose mounts per-service secrets under /run/secrets/<name>. Any
    variable named ``FOO`` whose ``FOO_FILE`` counterpart points at an
    existing, non-empty file will be hydrated from that file's contents. This
    lets the rest of the codebase keep reading plain env vars while the
    container never needs the secret baked into its image or env.
    """
    for key, path in list(os.environ.items()):
        if not key.endswith("_FILE"):
            continue
        target = key[:-5]
        if os.environ.get(target):
            continue
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                value = fh.read().strip()
        except OSError:
            continue
        if value:
            os.environ[target] = value


_hydrate_secret_files()


class Settings(BaseSettings):
    """Main configuration class."""

    # Server
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    API_KEY: str = os.getenv("API_KEY", "")  # REQUIRED — must be set via environment

    # Database — no hardcoded credentials; must be provided via environment
    DATABASE_URL: str = os.getenv("DATABASE_URL", "")

    # InfluxDB (time-series metrics)
    INFLUX_URL: str = os.getenv("INFLUX_URL", "http://localhost:8086")
    INFLUX_ORG: str = os.getenv("INFLUX_ORG", "primary")
    INFLUX_BUCKET: str = os.getenv("INFLUX_BUCKET", "aifirewall_metrics")
    INFLUX_TOKEN: str = os.getenv("INFLUX_TOKEN", "")

    # Redis — no hardcoded credentials; must be provided via environment
    REDIS_HOST: str = os.getenv("REDIS_HOST", "localhost")
    REDIS_PORT: int = int(os.getenv("REDIS_PORT", "6379"))
    REDIS_PASSWORD: str = os.getenv("REDIS_PASSWORD", "")
    REDIS_DB: int = int(os.getenv("REDIS_DB", "0"))

    # GPU Configuration
    GPU_ENABLED: bool = os.getenv("GPU_ENABLED", "true").lower() == "true"
    GPU_DEVICE_ID: int = int(os.getenv("GPU_DEVICE_ID", "0"))
    GPU_MEMORY_FRACTION: float = float(os.getenv("GPU_MEMORY_FRACTION", "0.8"))
    CUDA_VISIBLE_DEVICES: str = os.getenv("CUDA_VISIBLE_DEVICES", "0")

    # Packet Capture
    CAPTURE_INTERFACE: str = os.getenv("CAPTURE_INTERFACE", "eth0")
    PACKET_BUFFER_SIZE: int = int(os.getenv("PACKET_BUFFER_SIZE", "65535"))
    CAPTURE_TIMEOUT: int = int(os.getenv("CAPTURE_TIMEOUT", "100"))  # milliseconds

    # ML Model Batch Sizes
    BATCH_SIZE_GPU: int = 256
    BATCH_SIZE_CPU: int = 64

    # Features
    MAX_FLOWS_TRACKED: int = 10000
    FLOW_TIMEOUT: int = 300  # seconds

    # Signature Detection Engine (Phase 4)
    SIGNATURE_ENGINE_ENABLED: bool = os.getenv("SIGNATURE_ENGINE_ENABLED", "true").lower() == "true"
    SIGNATURE_CACHE_SIZE: int = int(os.getenv("SIGNATURE_CACHE_SIZE", "10000"))
    SIGNATURE_DETECTION_TIMEOUT_MS: int = int(os.getenv("SIGNATURE_DETECTION_TIMEOUT_MS", "50"))
    YARA_RULE_PATH: str = os.getenv("YARA_RULE_PATH", "backend/signatures/rules/yara")
    SNORT_RULE_PATH: str = os.getenv("SNORT_RULE_PATH", "backend/signatures/rules/snort")
    RULE_IMPORT_MAX_SIZE_MB: int = int(os.getenv("RULE_IMPORT_MAX_SIZE_MB", "10"))

    # Threat Intelligence — AlienVault OTX
    OTX_API_KEY: str = os.getenv("OTX_API_KEY", "")
    OTX_SERVER: str = os.getenv("OTX_SERVER", "https://otx.alienvault.com")
    OTX_ENABLED: bool = os.getenv("OTX_ENABLED", "false").lower() == "true"
    OTX_CACHE_TTL_SECONDS: int = int(os.getenv("OTX_CACHE_TTL_SECONDS", "3600"))
    OTX_REQUEST_TIMEOUT_SECONDS: int = int(os.getenv("OTX_REQUEST_TIMEOUT_SECONDS", "10"))
    OTX_MAX_CONCURRENT_REQUESTS: int = int(os.getenv("OTX_MAX_CONCURRENT_REQUESTS", "5"))

    # Enforcement (REM-003) — driver selection. ``monitor_only`` is the
    # safe default; deployments must explicitly opt into ``inline`` or
    # ``syslog`` once they have observed FPR for ≥ 24h.
    ENFORCEMENT_MODE: str = os.getenv("ENFORCEMENT_MODE", "monitor_only")
    IPTABLES_AUTO_EXPIRE: int = int(os.getenv("IPTABLES_AUTO_EXPIRE", "3600"))
    SYSLOG_SERVER: str = os.getenv("SYSLOG_SERVER", "")
    SYSLOG_PORT: int = int(os.getenv("SYSLOG_PORT", "514"))

    class Config:
        env_file = ".env"
        extra = "ignore"


# Global settings instance
settings = Settings()


class GPUManager:
    """Manages GPU detection and device initialization."""

    def __init__(self):
        self.cuda_available = False
        self.device_count = 0
        self.devices = []
        self.gpu_info = {}
        self.fallback_to_cpu = False

        self._detect_cuda()

    def _detect_cuda(self) -> None:
        """Detect NVIDIA CUDA capability."""
        try:
            import torch

            if not torch.cuda.is_available():
                logger.info("CUDA not available, falling back to CPU")
                self.fallback_to_cpu = True
                return

            self.cuda_available = True
            self.device_count = torch.cuda.device_count()

            logger.info(f"CUDA available: {self.device_count} GPU(s) detected")

            # Enumerate devices
            for i in range(self.device_count):
                device_name = torch.cuda.get_device_name(i)
                device_mem = torch.cuda.get_device_properties(i).total_memory / (1024**3)
                cc = torch.cuda.get_device_capability(i)

                device_info = {
                    "id": i,
                    "name": device_name,
                    "memory_gb": device_mem,
                    "compute_capability": f"{cc[0]}.{cc[1]}",
                }

                self.devices.append(device_name)
                self.gpu_info[i] = device_info

                logger.info(
                    f"GPU {i}: {device_name} ({device_mem:.1f}GB, "
                    f"Compute Capability {cc[0]}.{cc[1]})"
                )

            # Verify requested device exists
            if settings.GPU_DEVICE_ID >= self.device_count:
                logger.warning(
                    f"Requested GPU device {settings.GPU_DEVICE_ID} not available, "
                    f"using device 0"
                )
                settings.GPU_DEVICE_ID = 0

            logger.info(
                f"CUDA Driver Version: {torch.version.cuda}, "
                f"cuDNN Version: {torch.backends.cudnn.version()}"
            )

        except ImportError:
            logger.error("PyTorch not installed, GPU detection failed")
            self.fallback_to_cpu = True
        except Exception as e:
            logger.warning(f"GPU detection failed: {e}")
            self.fallback_to_cpu = True

    def get_device(self) -> str:
        """Get device string for PyTorch/TensorFlow."""
        if self.cuda_available and not self.fallback_to_cpu and settings.GPU_ENABLED:
            return f"cuda:{settings.GPU_DEVICE_ID}"
        return "cpu"

    def get_status(self) -> dict:
        """Get GPU status for dashboard."""
        return {
            "cuda_available": self.cuda_available,
            "device_count": self.device_count,
            "fallback_to_cpu": self.fallback_to_cpu,
            "devices": self.devices,
            "gpu_info": self.gpu_info,
            "current_device": self.get_device(),
        }

    def get_batch_size(self) -> int:
        """Get optimal batch size based on device."""
        if self.cuda_available and settings.GPU_ENABLED:
            return settings.BATCH_SIZE_GPU
        return settings.BATCH_SIZE_CPU


# Global GPU manager instance
gpu_manager = GPUManager()


def validate_required_settings() -> None:
    """Validate that all security-critical settings are provided via environment.
    Raises RuntimeError on startup if any required secret is missing or default."""
    errors = []
    if not settings.API_KEY:
        errors.append("API_KEY must be set via environment variable")
    if len(settings.API_KEY) < 32:
        errors.append("API_KEY must be at least 32 characters")
    if not settings.DATABASE_URL:
        errors.append("DATABASE_URL must be set via environment variable")
    if not settings.REDIS_PASSWORD:
        errors.append("REDIS_PASSWORD must be set via environment variable")
    if errors:
        for e in errors:
            logger.error(f"Configuration error: {e}")
        raise RuntimeError(
            "Missing required configuration. Set the following env vars: "
            + ", ".join(errors)
        )


def get_settings() -> Settings:
    """Get global settings instance."""
    return settings


def get_gpu_manager() -> GPUManager:
    """Get global GPU manager instance."""
    return gpu_manager
