"""Fair, bounded object reads with per-operation and page-sized deadlines."""

import asyncio
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from threading import BoundedSemaphore, Lock
from typing import Callable, Iterable

# Reads at once for the whole process. Eight times as many may wait for a turn.
MAX_CONTENT_READS = 16


class RetainedContentUnavailable(RuntimeError):
    """Eligibility cannot be established; this is not a policy exclusion."""


@dataclass(slots=True)
class _SlotWaiter:
    """FIFO admission queue entry woken directly by the releasing worker thread."""

    loop: asyncio.AbstractEventLoop
    event: asyncio.Event


def _loader_identity(load: Callable[[str], str]) -> tuple[int, ...]:
    """Identify a loader callable stably across repeated bound-method lookups."""

    self_obj = getattr(load, "__self__", None)
    func_obj = getattr(load, "__func__", None)
    if self_obj is not None and func_obj is not None:
        return (id(self_obj), id(func_obj))
    return (id(load),)


class RetainedContentReader:
    def __init__(
        self,
        *,
        max_workers: int = MAX_CONTENT_READS,
        timeout_seconds: float = 5.0,
        max_waiters: int | None = None,
    ):
        if timeout_seconds <= 0:
            raise ValueError("Content read deadline must be positive")
        resolved_max_waiters = max_workers * 8 if max_waiters is None else max_waiters
        if resolved_max_waiters < 0:
            raise ValueError("max_waiters cannot be negative")
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="content-read"
        )
        self._slots = BoundedSemaphore(max_workers)
        self._admission_lock = Lock()
        self._waiters: deque[_SlotWaiter] = deque()
        self._inflight: dict[tuple[tuple[int, ...], str], Future[str]] = {}
        self._max_workers = max_workers
        self._max_waiters = resolved_max_waiters
        self._timeout = timeout_seconds

    def _notify_head_locked(self) -> None:
        """Signal the head waiter immediately without busy-polling."""
        while self._waiters:
            head = self._waiters[0]
            if head.loop.is_closed():
                self._waiters.popleft()
                continue
            try:
                head.loop.call_soon_threadsafe(head.event.set)
                return
            except RuntimeError:
                self._waiters.popleft()

    def _release_slot(self) -> None:
        with self._admission_lock:
            self._slots.release()
            self._notify_head_locked()

    async def _acquire_slot(self, deadline: float) -> None:
        # A lane joins the shared queue for each object, so a large request
        # cannot overtake other requests already waiting for physical capacity.
        loop = asyncio.get_running_loop()
        if loop.time() >= deadline:
            raise RetainedContentUnavailable("Report content temporarily unavailable")

        waiter = _SlotWaiter(loop=loop, event=asyncio.Event())
        admitted = False
        with self._admission_lock:
            if not self._waiters and self._slots.acquire(blocking=False):
                return
            if len(self._waiters) >= self._max_waiters:
                raise RetainedContentUnavailable("Report content temporarily unavailable")
            self._waiters.append(waiter)
            if self._waiters[0] is waiter:
                waiter.event.set()
        try:
            while True:
                if loop.time() >= deadline:
                    raise RetainedContentUnavailable("Report content temporarily unavailable")
                with self._admission_lock:
                    if self._waiters[0] is waiter and self._slots.acquire(blocking=False):
                        self._waiters.popleft()
                        admitted = True
                        # Propagate wakeup if another slot is also free.
                        self._notify_head_locked()
                        return
                    waiter.event.clear()
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise RetainedContentUnavailable("Report content temporarily unavailable")
                try:
                    await asyncio.wait_for(waiter.event.wait(), timeout=remaining)
                except asyncio.TimeoutError as error:
                    raise RetainedContentUnavailable(
                        "Report content temporarily unavailable"
                    ) from error
        finally:
            if not admitted:
                with self._admission_lock:
                    try:
                        was_head = bool(self._waiters and self._waiters[0] is waiter)
                        self._waiters.remove(waiter)
                    except ValueError:
                        was_head = False
                    if was_head:
                        self._notify_head_locked()

    async def _await_future(self, future: Future[str], deadline: float) -> str:
        wrapped = asyncio.wrap_future(future)
        try:
            return await asyncio.wait_for(
                asyncio.shield(wrapped),
                timeout=max(0.0, min(self._timeout, deadline - asyncio.get_running_loop().time())),
            )
        except asyncio.TimeoutError as error:
            raise RetainedContentUnavailable("Report content temporarily unavailable") from error
        finally:
            # Consume late failures after request cancellation without
            # cancelling the underlying work or releasing its capacity.
            wrapped.add_done_callback(lambda done: None if done.cancelled() else done.exception())

    async def read_many(self, keys: Iterable[str], load: Callable[[str], str]) -> dict[str, str]:
        unique = list(dict.fromkeys(keys))
        waves = (len(unique) + self._max_workers - 1) // self._max_workers
        deadline = asyncio.get_running_loop().time() + waves * self._timeout
        loader_id = _loader_identity(load)

        async def read(key: str) -> str:
            inflight_key = (loader_id, key)
            with self._admission_lock:
                existing = self._inflight.get(inflight_key)
            if existing is not None:
                return await self._await_future(existing, deadline)

            # Waiting for another request's SDK calls is independently bounded.
            admission_deadline = min(deadline, asyncio.get_running_loop().time() + self._timeout)
            await self._acquire_slot(admission_deadline)

            future: Future[str] | None = None
            coalesced: Future[str] | None = None
            try:
                if asyncio.get_running_loop().time() >= admission_deadline:
                    raise RetainedContentUnavailable("Report content temporarily unavailable")
                with self._admission_lock:
                    coalesced = self._inflight.get(inflight_key)
                    if coalesced is not None:
                        self._slots.release()
                        self._notify_head_locked()
                    else:
                        future = self._executor.submit(load, key)
                        self._inflight[inflight_key] = future
            except BaseException:
                self._release_slot()
                raise

            if coalesced is not None:
                return await self._await_future(coalesced, deadline)

            assert future is not None

            def _finish(completed: Future[str]) -> None:
                with self._admission_lock:
                    if self._inflight.get(inflight_key) is completed:
                        self._inflight.pop(inflight_key, None)
                    self._slots.release()
                    self._notify_head_locked()

            # A request timeout cannot stop a running SDK call. Capacity belongs
            # to that call until its real completion, not to the awaiting task.
            future.add_done_callback(_finish)
            return await self._await_future(future, deadline)

        # Only worker lanes wait for capacity. Later keys start their admission
        # budget when a lane reaches them, not when the page is first submitted.
        pending = iter(unique)
        results: dict[str, str] = {}

        async def worker() -> None:
            for key in pending:
                results[key] = await read(key)

        tasks = [asyncio.create_task(worker()) for _ in range(min(len(unique), self._max_workers))]
        try:
            await asyncio.gather(*tasks)
            return {key: results[key] for key in unique}
        except BaseException:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)


retained_content_reader = RetainedContentReader()
