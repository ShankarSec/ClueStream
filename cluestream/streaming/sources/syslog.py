"""Syslog listener for ClueStream streaming ingestion (Phase 4).

Listens for syslog messages on UDP or TCP and passes them to a callback
for parsing and detection.

Mode-gated: only operates in LIVE or HYBRID mode.
"""
from __future__ import annotations

import logging
import socket
import threading
from typing import Callable, Optional

from ...mode import OperationMode, is_live

LOG = logging.getLogger(__name__)

__all__ = [
    "SyslogListener",
]


class SyslogListener:
    """Listens for syslog messages on UDP or TCP.

    Receives syslog messages and passes the raw text plus sender address
    to a callback function. Designed for low-throughput ingestion from
    network devices, firewalls, and syslog forwarders.

    Note: This is a simple syslog listener, not a full syslog parser.
    Callers should parse the received text into ClueStream events.
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 514,
        protocol: str = "udp",
        callback: Optional[Callable[[str, tuple], None]] = None,
        mode: OperationMode = OperationMode.OFFLINE,
        max_message_size: int = 65535,
    ):
        if not is_live(mode):
            raise ValueError(
                f"SyslogListener requires LIVE or HYBRID mode, got {mode.value}"
            )
        self.host = host
        self.port = port
        self.protocol = protocol.lower()
        self.callback = callback
        self.mode = mode
        self.max_message_size = max_message_size
        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None
        self.messages_received = 0
        self.errors = 0

        if self.protocol not in ("udp", "tcp"):
            raise ValueError(f"Invalid protocol: {protocol}. Use 'udp' or 'tcp'")

    def start(self) -> None:
        """Start the syslog listener thread."""
        if self.running:
            return
        self.running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        LOG.info(
            "SyslogListener started: %s://%s:%d", self.protocol, self.host, self.port
        )

    def stop(self) -> None:
        """Stop the syslog listener and close the socket."""
        self.running = False
        self._stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        LOG.info(
            "SyslogListener stopped: %d messages, %d errors",
            self.messages_received, self.errors,
        )

    def _run(self) -> None:
        """Main listener loop."""
        try:
            if self.protocol == "udp":
                self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._sock.bind((self.host, self.port))
            else:
                self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._sock.bind((self.host, self.port))
                self._sock.listen(5)
                self._sock.settimeout(1.0)
        except OSError as exc:
            LOG.error("Failed to bind syslog socket: %s", exc)
            self.errors += 1
            self.running = False
            return

        while self.running and not self._stop_event.is_set():
            try:
                if self.protocol == "udp":
                    data, addr = self._sock.recvfrom(self.max_message_size)
                    if self.callback:
                        try:
                            self.callback(
                                data.decode("utf-8", errors="replace"), addr
                            )
                            self.messages_received += 1
                        except Exception:  # pragma: no cover - defensive
                            LOG.exception("Syslog callback error")
                            self.errors += 1
                else:
                    try:
                        conn, addr = self._sock.accept()
                    except socket.timeout:
                        continue
                    with conn:
                        try:
                            data = conn.recv(self.max_message_size)
                            if data and self.callback:
                                self.callback(
                                    data.decode("utf-8", errors="replace"), addr
                                )
                                self.messages_received += 1
                        except Exception:  # pragma: no cover - defensive
                            LOG.exception("Syslog TCP callback error")
                            self.errors += 1
            except OSError:
                if self.running:
                    LOG.error("Syslog socket error")
                    self.errors += 1

    def stats(self) -> dict:
        """Return listener statistics."""
        return {
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "running": self.running,
            "messages_received": self.messages_received,
            "errors": self.errors,
        }
