"""Configurable, verifiable wiping for files and explicitly confirmed devices.

Randomness always comes from the operating system CSPRNG.  Deterministic pass
names can be combined cyclically, and optional whole-pass SHA-256 readback
verifies that the bytes accepted by the OS match the bytes generated.
"""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from . import lifox

RANDOM = "random"
_GUTMANN_DETERMINISTIC = (
    b"\x55", b"\xaa", b"\x92\x49\x24", b"\x49\x24\x92", b"\x24\x92\x49",
    *(bytes((value,)) for value in range(16)),
    b"\x92\x49\x24", b"\x49\x24\x92", b"\x24\x92\x49",
    b"\x6d\xb6\xdb", b"\xb6\xdb\x6d", b"\xdb\x6d\xb6",
)
_ALGORITHMS = {
    "random": (RANDOM,),
    "zero": (b"\x00",),
    "one": (b"\xff",),
    "aa": (b"\xaa",),
    "55": (b"\x55",),
    "aa55": (b"\xaa\x55",),
    "dod3": (b"\x00", b"\xff", RANDOM),
    "schneier7": (b"\x00", b"\xff", RANDOM, RANDOM, RANDOM, RANDOM, RANDOM),
    "gutmann": (RANDOM,) * 4 + _GUTMANN_DETERMINISTIC + (RANDOM,) * 4,
}


def available_algorithms() -> tuple[str, ...]:
    return tuple(_ALGORITHMS)


def resolve_plan(algorithms="random", passes: int | None = None) -> list[bytes | str]:
    if isinstance(algorithms, str):
        names = [part.strip().lower() for part in algorithms.split(",") if part.strip()]
    else:
        names = [str(part).strip().lower() for part in algorithms if str(part).strip()]
    if not names:
        raise ValueError("at least one wipe algorithm is required")
    unknown = [name for name in names if name not in _ALGORITHMS]
    if unknown:
        raise ValueError("unknown wipe algorithm(s): " + ", ".join(unknown))
    base = [item for name in names for item in _ALGORITHMS[name]]
    if passes is None:
        return base
    if not 1 <= passes <= 1024:
        raise ValueError("passes must be 1..1024")
    return [base[index % len(base)] for index in range(passes)]


def _pattern(pattern: bytes, size: int) -> bytes:
    repeats = (size + len(pattern) - 1) // len(pattern)
    return (pattern * repeats)[:size]


def _is_windows_device(path: str) -> bool:
    return os.name == "nt" and path.startswith("\\\\.\\")


def _is_block_device(target: Path) -> bool:
    try:
        return stat.S_ISBLK(target.stat().st_mode)
    except OSError:
        return False


def _check_not_mounted(target: Path) -> None:
    if os.name == "nt" or not _is_block_device(target):
        return
    wanted = os.path.realpath(str(target))
    wanted_name = os.path.basename(wanted)
    mounts = Path("/proc/self/mounts")
    if not mounts.exists():
        raise RuntimeError("cannot verify that the block device is unmounted")
    for line in mounts.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if not fields or not fields[0].startswith("/dev/"):
            continue
        source = os.path.realpath(fields[0].replace("\\040", " "))
        source_name = os.path.basename(source)
        is_partition = (Path("/sys/class/block") / source_name / "partition").exists()
        if source == wanted or (is_partition and source_name.startswith(wanted_name)):
            raise RuntimeError(f"device or one of its partitions is mounted: {source}")


def _device_size(handle, target: Path) -> int:
    try:
        current = os.lseek(handle.fileno(), 0, os.SEEK_CUR)
        size = os.lseek(handle.fileno(), 0, os.SEEK_END)
        os.lseek(handle.fileno(), current, os.SEEK_SET)
        if size > 0:
            return size
    except OSError:
        pass
    if os.name == "nt":
        import ctypes
        import msvcrt
        value = ctypes.c_longlong(0)
        ok = ctypes.windll.kernel32.GetFileSizeEx(
            ctypes.c_void_p(msvcrt.get_osfhandle(handle.fileno())), ctypes.byref(value))
        if ok and value.value > 0:
            return value.value
    raise RuntimeError(f"cannot determine target size: {target}")


def secure_wipe(path: str, passes: int | None = None, chunk: int = 1 << 20,
                progress=None, cancel=None, delete: bool = False,
                algorithms="random", verify: bool = False,
                allow_device: bool = False, confirm: str | None = None) -> dict:
    """Wipe a target and return an operation report.

    Regular files are truncated after the final pass and optionally deleted.
    Raw devices require ``allow_device=True`` and ``confirm`` exactly equal to
    the supplied path; Unix mounted devices are always rejected.  Devices are
    never truncated or deleted.
    """
    if chunk < 4096:
        raise ValueError("chunk too small")
    target = Path(path)
    raw = str(target)
    is_device = _is_block_device(target) or _is_windows_device(raw)
    if is_device:
        if not allow_device or confirm != raw:
            raise PermissionError("raw-device wiping requires allow_device and exact confirmation")
        _check_not_mounted(target)
    elif not target.is_file():
        raise FileNotFoundError(raw)

    import time
    plan = resolve_plan(algorithms, passes)
    started = time.time()
    checked = 0
    pfr_rejected = 0
    with open(target, "r+b", buffering=0) as handle:
        size = target.stat().st_size if not is_device else _device_size(handle, target)
        if size < 0:
            raise RuntimeError("invalid target size")
        for index, algorithm in enumerate(plan):
            if cancel is not None and cancel():
                raise RuntimeError("cancelled; target may be partially overwritten")
            handle.seek(0)
            remaining = size
            pass_hash = hashlib.sha256()
            while remaining > 0:
                if cancel is not None and cancel():
                    raise RuntimeError("cancelled; target may be partially overwritten")
                length = min(chunk, remaining)
                if algorithm == RANDOM:
                    block = os.urandom(length)
                    # PFR is a heuristic diagnostic, never a CSPRNG acceptance gate.
                    if not lifox.pfr_health(block[:65536]):
                        pfr_rejected += 1
                else:
                    block = _pattern(algorithm, length)
                written = handle.write(block)
                if written != length:
                    raise OSError(f"short write: {written} of {length} bytes")
                pass_hash.update(block)
                remaining -= length
                checked += 1
                if progress is not None:
                    progress(index + 1, len(plan), size - remaining, size)
            handle.flush()
            os.fsync(handle.fileno())
            if verify and size:
                handle.seek(0)
                read_hash = hashlib.sha256()
                remaining = size
                while remaining > 0:
                    block = handle.read(min(chunk, remaining))
                    if not block:
                        raise OSError("unexpected end of target during verification")
                    read_hash.update(block)
                    remaining -= len(block)
                if read_hash.digest() != pass_hash.digest():
                    raise RuntimeError(f"readback verification failed on pass {index + 1}")
        if not is_device:
            handle.truncate(0)
            handle.flush()
            os.fsync(handle.fileno())
    if delete and not is_device:
        target.unlink()
    return {
        "path": raw,
        "target_type": "device" if is_device else "file",
        "original_size": size,
        "passes": len(plan),
        "algorithms": [name if name == RANDOM else name.hex() for name in plan],
        "blocks_checked": checked,
        "randomness": "OS CSPRNG",
        "pfr_health": "diagnostic-only",
        "pfr_rejected_blocks": pfr_rejected,
        "verified": verify,
        "truncated": not is_device and not delete,
        "deleted": delete and not is_device,
        "elapsed_ms": round((time.time() - started) * 1000),
    }
