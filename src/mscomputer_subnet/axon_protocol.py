# Copyright (c) 2026 Ms. Computer. All rights reserved.
# SPDX-License-Identifier: LicenseRef-MsComputer-Miner
"""Connection admission for the public miner axon (uvicorn h11).

Uvicorn has no deadline for a request's headers: a client that opens a
connection and sends a partial header line holds a slot of the server's
concurrency bound until it goes away. ``BoundedH11Protocol`` adds two cheap
bounds below the application:

* a header deadline: a connection that has not delivered a complete request
  head within ``HEADER_TIMEOUT_SECONDS`` of opening (or of its previous
  response, on keep-alive) is closed;
* a per-source bound on fresh connections still waiting for their first
  request head: when one source address holds more than
  ``MAX_PENDING_PER_SOURCE`` of them, its oldest one is closed. Connections
  that already carried a request (validator keep-alive pools) never count,
  and the newest connection is always kept, so an honest burst is served.
"""

from __future__ import annotations

import asyncio
import logging
from collections import OrderedDict
from typing import Any

from uvicorn.protocols.http.h11_impl import H11Protocol

LOGGER = logging.getLogger(__name__)

# An honest client sends its request head with (or right after) the TLS
# handshake; 10 s covers a slow or lossy link many times over.
HEADER_TIMEOUT_SECONDS = 10.0
# Fresh connections without a request head per source address. The server's
# concurrency bound is 64, so one address can hold at most a quarter of it.
MAX_PENDING_PER_SOURCE = 16


def _pending_registry(server_state: Any) -> dict[str, OrderedDict[int, BoundedH11Protocol]]:
    registry = getattr(server_state, "_mscomputer_pending_by_source", None)
    if registry is None:
        registry = {}
        server_state._mscomputer_pending_by_source = registry
    return registry


class BoundedH11Protocol(H11Protocol):
    """H11Protocol with a request-head deadline and a per-source bound."""

    header_timeout: float = HEADER_TIMEOUT_SECONDS
    max_pending_per_source: int = MAX_PENDING_PER_SOURCE

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._header_timer: asyncio.TimerHandle | None = None
        self._armed_cycle: Any = None
        self._pending_source: str | None = None

    # Connection lifecycle -------------------------------------------------

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        self._arm(fresh=True)

    def connection_lost(self, exc: Exception | None) -> None:
        self._disarm()
        super().connection_lost(exc)

    def data_received(self, data: bytes) -> None:
        super().data_received(data)
        self._check_head()

    def on_response_complete(self) -> None:
        before = self.cycle
        super().on_response_complete()
        if self.transport.is_closing():
            return
        if self.cycle is before:
            # Waiting for the next request head on a keep-alive connection.
            self._arm(fresh=False)

    # Bounds ---------------------------------------------------------------

    def _arm(self, *, fresh: bool) -> None:
        self._disarm()
        self._armed_cycle = self.cycle
        self._header_timer = self.loop.call_later(self.header_timeout, self._head_deadline)
        if fresh and self.client:
            source = self.client[0]
            pending = _pending_registry(self.server_state).setdefault(source, OrderedDict())
            pending[id(self)] = self
            self._pending_source = source
            while len(pending) > self.max_pending_per_source:
                _, oldest = pending.popitem(last=False)
                oldest._pending_source = None
                LOGGER.info("axon connection closed: too many pending connections from one source")
                oldest._close()

    def _disarm(self) -> None:
        if self._header_timer is not None:
            self._header_timer.cancel()
            self._header_timer = None
        if self._pending_source is not None:
            registry = _pending_registry(self.server_state)
            pending = registry.get(self._pending_source)
            if pending is not None:
                pending.pop(id(self), None)
                if not pending:
                    del registry[self._pending_source]
            self._pending_source = None

    def _check_head(self) -> None:
        if self._header_timer is not None and self.cycle is not self._armed_cycle:
            self._disarm()

    def _head_deadline(self) -> None:
        self._header_timer = None
        if self.cycle is self._armed_cycle:
            LOGGER.info("axon connection closed: request head deadline exceeded")
            self._disarm()
            self._close()

    def _close(self) -> None:
        if self._header_timer is not None:
            self._header_timer.cancel()
            self._header_timer = None
        if not self.transport.is_closing():
            self.transport.close()
