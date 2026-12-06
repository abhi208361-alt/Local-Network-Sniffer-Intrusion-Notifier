from __future__ import annotations

from queue import Empty, Full, Queue
from threading import Event, Lock, Thread
from time import monotonic
from typing import Callable


class PersistenceQueue:
    """Bounded handoff from capture processing to database persistence."""

    def __init__(
        self,
        process: Callable[[dict], None] | None = None,
        maxsize: int = 4096,
        *,
        process_batch: Callable[[list[dict]], None] | None = None,
        batch_size: int = 64,
        batch_wait_seconds: float = 0.01,
    ) -> None:
        if maxsize < 1 or batch_size < 1 or batch_wait_seconds < 0:
            raise ValueError("queue and batch bounds must be valid positive values")
        if process is None and process_batch is None:
            raise ValueError("a processing callback is required")
        self._process = process
        self._process_batch = process_batch
        self._batch_size = batch_size
        self._batch_wait_seconds = batch_wait_seconds
        self._queue: Queue[dict] = Queue(maxsize=maxsize)
        self._stop = Event()
        self._lock = Lock()
        self._thread: Thread | None = None
        self._accepting = False
        self.dropped = 0
        self.failed = 0
        self.last_error: str | None = None
        self.processed_batches = 0
        self.processed_records = 0
        self._in_flight = 0

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    @property
    def capacity(self) -> int:
        return self._queue.maxsize

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight

    @property
    def running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._accepting = True
            self._thread = Thread(target=self._run, daemon=True, name="sniffer-persistence")
            self._thread.start()

    def submit(self, metadata: dict) -> bool:
        with self._lock:
            if not self._accepting:
                self.dropped += 1
                return False
            try:
                self._queue.put_nowait(dict(metadata))
                return True
            except Full:
                self.dropped += 1
                return False

    def stop(self, timeout: float = 15) -> bool:
        with self._lock:
            self._accepting = False
            self._stop.set()
            thread = self._thread
        if thread is not None:
            thread.join(timeout=max(timeout, 0))
        drained = thread is None or not thread.is_alive()
        if drained:
            with self._lock:
                if self._thread is thread:
                    self._thread = None
        return drained

    def _run(self) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                first = self._queue.get(timeout=0.1)
            except Empty:
                continue
            batch = [first]
            deadline = monotonic() + self._batch_wait_seconds
            while len(batch) < self._batch_size and not self._stop.is_set():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    break
                try:
                    batch.append(self._queue.get(timeout=remaining))
                except Empty:
                    break
            with self._lock:
                self._in_flight = len(batch)
            try:
                if self._process_batch is not None:
                    self._process_batch(batch)
                else:
                    for metadata in batch:
                        self._process(metadata)
                self.processed_batches += 1
                self.processed_records += len(batch)
            except Exception as exc:
                self.failed += len(batch)
                self.last_error = str(exc)[:500] or exc.__class__.__name__
            finally:
                for _metadata in batch:
                    self._queue.task_done()
                with self._lock:
                    self._in_flight = 0
