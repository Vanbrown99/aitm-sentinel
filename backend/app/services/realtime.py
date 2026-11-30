"""Thread-safe publish/subscribe hub for the live dashboard.

Routes and services are plain (synchronous) functions running in worker threads, while WebSocket handlers are
asyncio coroutines. `publish` may therefore be called from any thread: it hands the message to the event loop.
Messages carry only what a read-only dashboard user may already read through the REST API.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

MAX_CLIENTS = 100
QUEUE_SIZE = 100


class Client:
    def __init__(self) -> None:
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_SIZE)
        self.dropped = 0


class Hub:
    def __init__(self) -> None:
        self.loop: asyncio.AbstractEventLoop | None = None
        self.clients: set[Client] = set()

    def attach(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop

    def register(self) -> Client | None:
        if len(self.clients) >= MAX_CLIENTS:
            return None
        client = Client()
        self.clients.add(client)
        return client

    def unregister(self, client: Client) -> None:
        self.clients.discard(client)

    def publish(self, message_type: str, data: dict[str, Any]) -> None:
        """Safe to call from any thread. Silently does nothing when nobody can be listening."""
        loop = self.loop
        if loop is None or loop.is_closed() or not self.clients:
            return
        message = {"type": message_type, "at": datetime.now(timezone.utc).isoformat(), "data": data}
        try:
            loop.call_soon_threadsafe(self._fan_out, message)
        except RuntimeError:  # loop shut down between the check and the call
            logger.debug("Live hub: event loop is closed")

    def _fan_out(self, message: dict) -> None:
        for client in list(self.clients):
            if client.queue.full():  # slow client: drop its oldest message and tell it to resynchronise
                client.queue.get_nowait()
                client.dropped += 1
            client.queue.put_nowait(message)


hub = Hub()
