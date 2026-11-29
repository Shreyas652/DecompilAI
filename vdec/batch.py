"""A process-pool map that survives a worker dying.

multiprocessing.Pool replaces a worker that dies (killed, crashed) but loses
the task it was running, so imap/map then wait forever. Here each task has its
own result handle and a timeout: a lost task yields LOST after `timeout`
seconds and the batch goes on.
"""

from multiprocessing import Pool

LOST = "lost"


def robust_map(fn, items, jobs, timeout=900, maxtasksperchild=200):
    """Yield fn(item) for each item, in order; LOST for a task that never returns."""
    with Pool(jobs, maxtasksperchild=maxtasksperchild) as pool:
        handles = [pool.apply_async(fn, (it,)) for it in items]
        for h in handles:
            try:
                yield h.get(timeout=timeout)
            except Exception:  # timeout, or the task raised in the worker
                yield LOST
