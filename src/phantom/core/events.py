"""Thread-safe in-process pub/sub used for live UI updates (SSE/WebSocket) and cross-component signals."""
from __future__ import annotations

import asyncio
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class Event:
    topic: str  # e.g. task.state, exec.output, estop, model.loaded
    data: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    seq: int = 0


class EventBus:
    def __init__(self, history: int = 500):
        self._subs: list[tuple[str, Callable[[Event], None]]] = []
        self._lock = threading.Lock()
        self._seq = 0
        self._history: deque[Event] = deque(maxlen=history)

    def subscribe(self, prefix: str, cb: Callable[[Event], None]) -> Callable[[], None]:
        entry = (prefix, cb)
        with self._lock:
            self._subs.append(entry)

        def unsubscribe() -> None:
            with self._lock:
                if entry in self._subs:
                    self._subs.remove(entry)

        return unsubscribe

    def publish(self, topic: str, **data: Any) -> Event:
        with self._lock:
            self._seq += 1
            ev = Event(topic=topic, data=data, seq=self._seq)
            self._history.append(ev)
            targets = [cb for p, cb in self._subs if topic.startswith(p)]
        for cb in targets:
            try:
                cb(ev)
            except Exception:  # a broken subscriber must never break the publisher
                pass
        return ev

    def recent(self, prefix: str = "", after_seq: int = 0) -> list[Event]:
        with self._lock:
            return [e for e in self._history if e.seq > after_seq and e.topic.startswith(prefix)]

    def async_queue(self, prefix: str = "", maxsize: int = 1000) -> tuple[asyncio.Queue[Event], Callable[[], None]]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[Event] = asyncio.Queue(maxsize=maxsize)

        def push(ev: Event) -> None:
            def _put() -> None:
                if not q.full():
                    q.put_nowait(ev)

            loop.call_soon_threadsafe(_put)

        return q, self.subscribe(prefix, push)
