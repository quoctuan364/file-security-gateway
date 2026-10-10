"""ClamAV TCP scanner client implementing fail-closed INSTREAM protocol."""

import asyncio
import struct
import time
from pathlib import Path

from app.core.config import settings
from app.core.logging import logger
from app.core.state_machine import ScanState
from app.scanner.base import BaseScanner, ScannerResult


class ClamAVScanner(BaseScanner):
    """
    Communicates with ClamAV daemon (clamd) over TCP socket.
    Strictly follows the fail-closed paradigm: any timeout, network disconnect,
    daemon error, or unexpected response returns ScanState.ERROR.
    """

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        timeout: float | None = None,
    ):
        self.host = host or settings.CLAMAV_HOST
        self.port = port or settings.CLAMAV_PORT
        self.timeout = timeout or settings.CLAMAV_TIMEOUT_SECONDS

    async def _send_command(self, cmd: bytes) -> str:
        """Send a single null-terminated command and return the decoded response."""
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port),
            timeout=self.timeout,
        )
        try:
            writer.write(cmd)
            await writer.drain()
            response_data = await asyncio.wait_for(
                reader.read(4096),
                timeout=self.timeout,
            )
            return response_data.decode("utf-8", errors="replace").strip("\x00\r\n")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception as exc:
                logger.debug("Socket close notice: %s", exc)

    async def ping(self) -> bool:
        """Check clamd daemon health with zPING command."""
        try:
            response = await self._send_command(b"zPING\x00")
            return "PONG" in response
        except Exception as exc:
            logger.warning(
                "ClamAV ping health check failed",
                extra={"clamav_host": self.host, "error": str(exc)},
            )
            return False

    async def get_version(self) -> str:
        """Fetch version and signature database info with zVERSION command."""
        try:
            return await self._send_command(b"zVERSION\x00")
        except Exception:
            return "ClamAV (Offline)"

    async def scan_file(self, file_path: Path) -> ScannerResult:
        """
        Stream file to clamd using zINSTREAM protocol and parse verdict.
        FAIL-CLOSED: Never returns CLEAN if any exception or timeout occurs.
        """
        start_time = time.monotonic()
        engine_name = "ClamAV Daemon"

        if not file_path.exists():
            return ScannerResult(
                status=ScanState.ERROR,
                engine_name=engine_name,
                error_message=f"Target file '{file_path}' does not exist on disk.",
            )

        reader = None
        writer = None
        try:
            # 1. Connect to ClamAV TCP daemon
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.timeout,
            )

            # 2. Send zINSTREAM command
            writer.write(b"zINSTREAM\x00")
            await writer.drain()

            # 3. Stream file contents in sized chunks: [4-byte big-endian length][chunk]
            chunk_size = settings.CLAMAV_STREAM_CHUNK_SIZE_BYTES
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    # Write big-endian unsigned 32-bit integer length header
                    writer.write(struct.pack("!I", len(chunk)))
                    writer.write(chunk)
                    await writer.drain()

            # 4. Terminate stream with zero length chunk: [0, 0, 0, 0]
            writer.write(struct.pack("!I", 0))
            await writer.drain()

            # 5. Read response from clamd
            raw_response_bytes = await asyncio.wait_for(
                reader.read(4096),
                timeout=self.timeout,
            )
            raw_response = raw_response_bytes.decode("utf-8", errors="replace").strip("\x00\r\n")

            duration_ms = int((time.monotonic() - start_time) * 1000)

            # 6. Parse response line
            # Expected formats:
            # "stream: OK"
            # "stream: <Signature> FOUND"
            # "stream: <Message> ERROR"
            if "FOUND" in raw_response:
                # Malicious verdict: extract threat signature name
                parts = raw_response.split(":")
                threat_info = parts[1].strip() if len(parts) > 1 else raw_response
                detection_name = threat_info.replace("FOUND", "").strip()
                logger.warning(
                    "Threat detected by ClamAV",
                    extra={"detection_name": detection_name, "raw": raw_response},
                )
                return ScannerResult(
                    status=ScanState.MALICIOUS,
                    detection_name=detection_name,
                    engine_name=engine_name,
                    duration_ms=duration_ms,
                    raw_output=raw_response,
                )

            if "OK" in raw_response:
                # Clean verdict
                return ScannerResult(
                    status=ScanState.CLEAN,
                    engine_name=engine_name,
                    duration_ms=duration_ms,
                    raw_output=raw_response,
                )

            # If response contains ERROR or unexpected string, fail closed
            logger.error("ClamAV daemon returned error or unexpected response: %s", raw_response)
            return ScannerResult(
                status=ScanState.ERROR,
                engine_name=engine_name,
                duration_ms=duration_ms,
                raw_output=raw_response,
                error_message=f"Scanner returned unexpected response: {raw_response}",
            )

        except TimeoutError:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.error("ClamAV scan timed out after %s seconds (FAIL-CLOSED)", self.timeout)
            return ScannerResult(
                status=ScanState.ERROR,
                engine_name=engine_name,
                duration_ms=duration_ms,
                error_message=f"Scanner timed out after {self.timeout}s (fail-closed applied)",
            )
        except Exception as exc:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.error(
                "Failed to communicate with ClamAV daemon: %s (FAIL-CLOSED)",
                str(exc),
            )
            return ScannerResult(
                status=ScanState.ERROR,
                engine_name=engine_name,
                duration_ms=duration_ms,
                error_message=f"Scanner communication failed: {exc} (fail-closed applied)",
            )
        finally:
            if writer:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception as exc:
                    logger.debug("Socket close error: %s", exc)
