"""Advanced random-fill wiping backed by the Lifox native core.

Each pass overwrites the file with OS randomness, verifies the buffer with the
PFR additive-energy health check before writing it, flushes to disk, and the
file is finally truncated to zero length.  The result is a report dictionary
that the GUI can display verbatim.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from . import lifox


def secure_wipe(path: str, passes: int = 3, chunk: int = 1 << 20,
                progress=None, cancel=None, delete: bool = False) -> dict:
    if passes < 1 or passes > 32:
        raise ValueError("passes must be 1..32")
    if chunk < 4096:
        raise ValueError("chunk too small")
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(str(target))
    size = target.stat().st_size
    started = time.time()
    checked = 0
    with open(target, "r+b") as handle:
        for index in range(passes):
            handle.seek(0)
            remaining = size
            while remaining > 0:
                if cancel is not None and cancel():
                    raise RuntimeError("cancelled")
                block = os.urandom(min(chunk, remaining))
                if not lifox.pfr_health(block[:65536]):
                    raise RuntimeError("random buffer failed PFR health check")
                handle.write(block)
                remaining -= len(block)
                checked += 1
                if progress is not None:
                    progress(index + 1, passes, size - remaining, size)
            handle.flush()
            os.fsync(handle.fileno())
        handle.truncate(0)
        handle.flush()
        os.fsync(handle.fileno())
    if delete:
        target.unlink()
    return {
        "path": str(target),
        "original_size": size,
        "passes": passes,
        "blocks_checked": checked,
        "pfr_health": "pass",
        "truncated": not delete,
        "deleted": delete,
        "elapsed_ms": round((time.time() - started) * 1000),
    }
