"""
Packet capture service - runs independently, streams captured packets to Redis.
This is the separate service that feeds the FastAPI backend.
"""
import logging
import asyncio
import json
import math
from typing import Optional
import redis
from redis import Redis
from config import settings, gpu_manager
from capture.packet_capture import PacketCapture, PacketMetadata
from capture.flow_tracker import FlowTracker, NetworkFlow
from capture.metadata_extractor import MetadataExtractor
from utils.audit_logging import log_audit_event


def _safe_json(obj):
    """JSON encoder that handles bytes, NaN, and Inf."""
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")

# Configure logging
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class CaptureService:
    """Main packet capture service."""

    def __init__(self):
        self.redis_pool: Optional[Redis] = None
        self.packet_capture: Optional[PacketCapture] = None
        self.flow_tracker: Optional[FlowTracker] = None
        self.metadata_extractor: Optional[MetadataExtractor] = None
        self.packet_count = 0
        self.flow_count = 0
        self.running = False

    def initialize(self) -> None:
        """Initialize capture service components."""
        logger.info("Initializing packet capture service...")

        # Connect to Redis
        try:
            self.redis_pool = redis.Redis(
                host=settings.REDIS_HOST,
                port=settings.REDIS_PORT,
                password=settings.REDIS_PASSWORD,
                db=settings.REDIS_DB,
                decode_responses=False  # Keep bytes for serialization
            )
            self.redis_pool.ping()
            logger.info(f"Connected to Redis at {settings.REDIS_HOST}:{settings.REDIS_PORT}")
        except Exception as e:
            logger.error(f"Failed to connect to Redis: {e}")
            raise

        # Initialize components
        self.packet_capture = PacketCapture(interface=settings.CAPTURE_INTERFACE)
        self.packet_capture.set_packet_callback(self._on_packet_captured)

        self.flow_tracker = FlowTracker(
            max_flows=settings.MAX_FLOWS_TRACKED,
            timeout_seconds=settings.FLOW_TIMEOUT
        )

        self.metadata_extractor = MetadataExtractor()

        # Report GPU status
        gpu_status = gpu_manager.get_status()
        logger.info(f"GPU Status: {gpu_status}")

        log_audit_event(
            action="CAPTURE_SERVICE_STARTED",
            actor="capture_service",
            resource="packet_capture",
            result="SUCCESS",
            details=gpu_status
        )

    def _on_packet_captured(self, metadata: PacketMetadata) -> None:
        """Callback when packet is captured."""
        self.packet_count += 1

        try:
            # Extract ML features
            packet_features = self.metadata_extractor.extract_packet_features(metadata)

            # Update or create flow
            flow = self.flow_tracker.process_packet(metadata)

            if flow:
                self.flow_count += 1
                flow_features = self.metadata_extractor.extract_flow_features(flow)

                # Publish to Redis Streams for backend consumption
                # Topic: capture:packets
                packet_msg = {
                    "type": "packet",
                    "metadata": metadata.to_dict(),
                    "features": packet_features,
                }

                self.redis_pool.xadd(
                    "capture:packets",
                    {"data": json.dumps(packet_msg, default=_safe_json)}
                )

                # Topic: capture:flows (publish frequently for real-time UI)
                if self.packet_count % 10 == 0:  # Publish every 10 packets
                    flow_msg = {
                        "type": "flow",
                        "flow_data": flow.to_dict(),
                        "features": flow_features,
                    }

                    self.redis_pool.xadd(
                        "capture:flows",
                        {"data": json.dumps(flow_msg, default=_safe_json)}
                    )

            # Log metrics periodically
            if self.packet_count % 500 == 0:
                stats = self.flow_tracker.get_stats()
                logger.info(
                    f"Capture stats - Packets: {self.packet_count}, "
                    f"Active Flows: {stats['active_flows']}, "
                    f"Bytes: {stats['total_bytes_processed']}"
                )

                # Publish metrics to Redis
                metrics = {
                    "packet_count": self.packet_count,
                    "flow_count": self.flow_count,
                    "active_flows": stats['active_flows'],
                    "total_bytes": stats['total_bytes_processed'],
                    "total_packets": stats['total_packets_processed'],
                }

                self.redis_pool.set(
                    "capture:metrics",
                    json.dumps(metrics, default=_safe_json)
                )

        except Exception as e:
            logger.error(f"Error in packet callback: {e}")

    def start(self) -> None:
        """Start the capture service."""
        self.running = True
        logger.info(f"Starting packet capture on interface: {settings.CAPTURE_INTERFACE}")

        try:
            self.packet_capture.start_capture()
        except KeyboardInterrupt:
            logger.info("Capture service stopped by user")
            self.stop()
        except Exception as e:
            logger.error(f"Capture service error: {e}")
            self.stop()
            raise

    def stop(self) -> None:
        """Stop the capture service cleanly."""
        self.running = False
        logger.info("Stopping packet capture service...")

        log_audit_event(
            action="CAPTURE_SERVICE_STOPPED",
            actor="capture_service",
            resource="packet_capture",
            result="SUCCESS",
            details={
                "total_packets": self.packet_count,
                "total_flows": self.flow_count,
            }
        )

        if self.redis_pool:
            self.redis_pool.close()


def main():
    """Entry point for capture service."""
    service = CaptureService()

    try:
        service.initialize()
        service.start()
    except Exception as e:
        logger.error(f"Failed to start capture service: {e}")
        raise


if __name__ == "__main__":
    main()
