"""Asynchronous facade over the blocking driver API.

python-oracledb implements asyncio only for Thin mode, so a Thick deployment runs the
blocking API in worker threads. Only the operations this application uses are exposed.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import oracledb


async def run_blocking[T](
    function: Callable[..., T],
    *args: Any,
    cancel: Callable[[], None] | None = None,
    **kwargs: Any,
) -> T:
    """Run one driver call in a thread and never abandon it while it uses a session.

    A thread cannot be cancelled. The session is asked to break the current call and the
    cancellation is delivered once the driver has actually stopped using the session.
    """
    task = asyncio.ensure_future(asyncio.to_thread(function, *args, **kwargs))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        if cancel is not None:
            try:
                await asyncio.to_thread(cancel)
            except oracledb.Error:
                pass
        await asyncio.wait({task})
        if not task.cancelled():
            task.exception()
        raise


class ThreadedCursor:
    def __init__(self, cursor: oracledb.Cursor, cancel: Callable[[], None]) -> None:
        self._cursor = cursor
        self._cancel = cancel

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in {"_cursor", "_cancel"}:
            object.__setattr__(self, name, value)
        else:
            setattr(self._cursor, name, value)

    async def execute(self, *args: Any, **kwargs: Any) -> None:
        await run_blocking(self._cursor.execute, *args, cancel=self._cancel, **kwargs)

    async def fetchone(self) -> Any:
        return await run_blocking(self._cursor.fetchone, cancel=self._cancel)

    async def fetchmany(self, size: int) -> Any:
        return await run_blocking(self._cursor.fetchmany, size, cancel=self._cancel)

    def close(self) -> None:
        self._cursor.close()


class ThreadedConnection:
    def __init__(self, connection: oracledb.Connection) -> None:
        self._connection = connection

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "_connection":
            object.__setattr__(self, name, value)
        else:
            setattr(self._connection, name, value)

    @property
    def raw(self) -> oracledb.Connection:
        return self._connection

    def cursor(self) -> ThreadedCursor:
        return ThreadedCursor(self._connection.cursor(), self._connection.cancel)

    async def commit(self) -> None:
        # A commit in flight is never broken on purpose: its outcome must be known.
        await run_blocking(self._connection.commit)

    async def rollback(self) -> None:
        await run_blocking(self._connection.rollback)

    async def close(self) -> None:
        await run_blocking(self._connection.close)


class ThreadedPool:
    def __init__(self, pool: oracledb.ConnectionPool) -> None:
        self._pool = pool

    async def acquire(self) -> ThreadedConnection:
        task = asyncio.ensure_future(asyncio.to_thread(self._pool.acquire))
        try:
            return ThreadedConnection(await asyncio.shield(task))
        except asyncio.CancelledError:
            # A session obtained after the caller left must still go back to the pool.
            task.add_done_callback(self._give_back)
            raise

    def _give_back(self, task: asyncio.Future[oracledb.Connection]) -> None:
        if not task.cancelled() and task.exception() is None:
            task.get_loop().run_in_executor(None, self._pool.release, task.result())

    async def release(self, connection: ThreadedConnection) -> None:
        await run_blocking(self._pool.release, connection.raw)

    async def drop(self, connection: ThreadedConnection) -> None:
        await run_blocking(self._pool.drop, connection.raw)

    async def close(self, *, force: bool = False) -> None:
        await run_blocking(self._pool.close, force)


async def create_threaded_pool(**arguments: Any) -> ThreadedPool:
    return ThreadedPool(await run_blocking(oracledb.create_pool, **arguments))


async def connect_threaded(**arguments: Any) -> ThreadedConnection:
    return ThreadedConnection(await run_blocking(oracledb.connect, **arguments))
