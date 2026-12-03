"""Wait until a ThreadPoolExecutor has finished every job queued before now."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor


def drain_quietly(*pools: ThreadPoolExecutor, timeout: float = 30.0) -> None:
    """``drain`` each pool in order for tearDown; a timeout is not an error."""
    for pool in pools:
        try:
            drain(pool, timeout)
        except Exception:  # noqa: BLE001 - cleanup reports the real failure
            pass


def drain(pool: ThreadPoolExecutor, timeout: float = 30.0) -> None:
    """Block until all earlier jobs of ``pool`` have finished.

    Submitting one empty job only proves that earlier jobs have *started*
    (the queue is FIFO), so a cancelled run could still be writing to a
    temporary database when the test removes it. Here one job per worker
    waits on a shared barrier: the barrier opens only when every worker is
    free at the same time, that is when nothing queued earlier is running.
    """
    workers = max(1, int(getattr(pool, "_max_workers", 1)))
    barrier = threading.Barrier(workers)
    futures = [pool.submit(barrier.wait, timeout) for _ in range(workers)]
    for future in futures:
        future.result(timeout=timeout + 5)
