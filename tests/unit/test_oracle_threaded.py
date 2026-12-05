import asyncio
import threading
from typing import Any

import pytest

from oracle_mcp.infrastructure.oracle.threaded import ThreadedConnection, ThreadedPool


class BlockingCursor:
    def __init__(self, connection: "BlockingConnection") -> None:
        self.connection = connection
        self.arraysize = 1

    def execute(self, statement: str, *_args: Any, **_kwargs: Any) -> None:
        if statement == "BLOCK":
            self.connection.running.set()
            self.connection.broken.wait(5)
            self.connection.finished = True

    def fetchone(self) -> tuple[int]:
        return (1,)

    def close(self) -> None:
        self.connection.closed_cursors += 1


class BlockingConnection:
    def __init__(self) -> None:
        self.running = threading.Event()
        self.broken = threading.Event()
        self.finished = False
        self.closed_cursors = 0
        self.call_timeout = 0

    def cursor(self) -> BlockingCursor:
        return BlockingCursor(self)

    def cancel(self) -> None:
        self.broken.set()


class SlowPool:
    def __init__(self) -> None:
        self.proceed = threading.Event()
        self.released = threading.Event()

    def acquire(self) -> BlockingConnection:
        self.proceed.wait(5)
        return BlockingConnection()

    def release(self, _connection: BlockingConnection) -> None:
        self.released.set()


async def test_calls_and_attributes_reach_the_driver_session() -> None:
    raw = BlockingConnection()
    connection: Any = ThreadedConnection(raw)  # type: ignore[arg-type]
    connection.call_timeout = 5000
    cursor = connection.cursor()
    cursor.arraysize = 10
    await cursor.execute("SELECT 1 FROM DUAL")
    assert await cursor.fetchone() == (1,)
    cursor.close()
    assert (raw.call_timeout, cursor.arraysize, raw.closed_cursors) == (5000, 10, 1)


async def test_cancellation_breaks_the_call_and_waits_for_the_session_to_be_free() -> None:
    raw = BlockingConnection()
    connection: Any = ThreadedConnection(raw)  # type: ignore[arg-type]
    task = asyncio.create_task(connection.cursor().execute("BLOCK"))
    await asyncio.to_thread(raw.running.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert raw.broken.is_set()
    assert raw.finished


async def test_session_acquired_after_cancellation_returns_to_the_pool() -> None:
    raw = SlowPool()
    task = asyncio.create_task(ThreadedPool(raw).acquire())  # type: ignore[arg-type]
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    raw.proceed.set()
    assert await asyncio.to_thread(raw.released.wait, 5)
