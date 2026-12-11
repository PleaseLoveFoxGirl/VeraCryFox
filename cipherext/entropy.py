"""Interactive entropy collection anchored in the operating system CSPRNG.

Mouse/keyboard events are supplemental input, never the sole randomness source.
Keyboard characters are not recorded; only event type, code and timing enter the
pool, so this module must not be used as a password keylogger.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import threading
import time
from pathlib import Path


def _hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    output = bytearray()
    previous = b""
    for counter in range(1, (length + 63) // 64 + 1):
        previous = hmac.new(prk, previous + info + bytes((counter,)), hashlib.sha512).digest()
        output.extend(previous)
    return bytes(output[:length])


class EntropyCollector:
    def __init__(self) -> None:
        self._pool = os.urandom(64)
        self._counter = 0
        self._mouse_events = 0
        self._key_events = 0
        self._lock = threading.Lock()

    @property
    def mouse_events(self) -> int:
        return self._mouse_events

    @property
    def key_events(self) -> int:
        return self._key_events

    @property
    def event_credits(self) -> float:
        """Conservative UI progress credits, not an entropy guarantee."""
        return min(256.0, self._mouse_events + self._key_events * 0.5)

    def _mix(self, kind: bytes, payload: bytes) -> None:
        with self._lock:
            self._counter += 1
            event = (kind + struct.pack(">QQ", self._counter, time.monotonic_ns())
                     + payload + os.urandom(32))
            self._pool = hmac.new(self._pool, event, hashlib.sha512).digest()

    def add_mouse_motion(self, x: int, y: int) -> None:
        self._mouse_events += 1
        self._mix(b"VCFX-mouse-v1", struct.pack(">qq", int(x), int(y)))

    def add_key_event(self, keycode: int = 0, pressed: bool = True) -> None:
        self._key_events += 1
        self._mix(b"VCFX-key-v1", struct.pack(">IB", int(keycode) & 0xFFFFFFFF, bool(pressed)))

    def generate(self, length: int = 64, info: bytes = b"VeraCryFox interactive key v1") -> bytes:
        if not 16 <= length <= 1 << 20:
            raise ValueError("key length must be 16..1048576 bytes")
        with self._lock:
            seed = hmac.new(self._pool, os.urandom(64), hashlib.sha512).digest()
        return _hkdf_sha512(seed, os.urandom(64), info, length)

    def clear(self) -> None:
        with self._lock:
            self._pool = os.urandom(64)
            self._counter = self._mouse_events = self._key_events = 0


def generate_keyfile(path: str, collector: EntropyCollector | None = None,
                     length: int = 64, overwrite: bool = False) -> dict:
    if not overwrite and Path(path).exists():
        raise FileExistsError(path)
    collector = collector or EntropyCollector()
    data = collector.generate(length)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    descriptor = os.open(path, flags | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return {"path": str(path), "size": length,
            "mouse_events": collector.mouse_events,
            "key_events": collector.key_events,
            "event_credits": collector.event_credits,
            "randomness": "OS CSPRNG + interactive events + HKDF-SHA-512"}
