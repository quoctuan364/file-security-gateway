"""Deterministic mock ClamAV TCP daemon server for integration & security tests."""

import asyncio
import struct


class MockClamAVServer:
    """Simulates ClamAV daemon TCP protocol for deterministic local testing."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self.server: asyncio.Server | None = None
        self.simulate_timeout: bool = False
        self.simulate_error: bool = False
        self.simulate_disconnect: bool = False
        self.simulate_malicious: bool = False
        self.custom_threat_name: str = "Win.Test.EICAR_HDB-1"

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            if self.simulate_disconnect:
                writer.close()
                await writer.wait_closed()
                return

            # Read command up to null byte
            cmd_data = await reader.readuntil(b"\x00")
            cmd = cmd_data.rstrip(b"\x00").decode("utf-8", errors="ignore")

            if cmd == "zPING":
                if self.simulate_timeout:
                    await asyncio.sleep(10)
                writer.write(b"PONG\x00")
                await writer.drain()

            elif cmd == "zVERSION":
                writer.write(b"ClamAV 1.4.1/MockEngine\x00")
                await writer.drain()

            elif cmd == "zINSTREAM":
                if self.simulate_timeout:
                    await asyncio.sleep(10)

                # Read chunked stream: [4-byte big-endian length][chunk bytes] ... until len == 0
                payload = bytearray()
                while True:
                    length_bytes = await reader.readexactly(4)
                    (chunk_len,) = struct.unpack("!I", length_bytes)
                    if chunk_len == 0:
                        break
                    chunk = await reader.readexactly(chunk_len)
                    payload.extend(chunk)

                if self.simulate_error:
                    writer.write(b"stream: Clamd engine internal crash ERROR\x00")
                elif (
                    self.simulate_malicious
                    or b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in payload
                    or b"FSG-TEST-MALWARE-SIGNATURE" in payload
                ):
                    writer.write(f"stream: {self.custom_threat_name} FOUND\x00".encode())
                else:
                    writer.write(b"stream: OK\x00")

                await writer.drain()

        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> int:
        """Start listening on an ephemeral port."""
        self.server = await asyncio.start_server(self.handle_client, self.host, self.port)
        # Fetch the allocated ephemeral port
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        """Stop mock daemon server."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
