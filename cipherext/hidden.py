"""Plausibly deniable hidden volume.

Carrier layout (no magic, no headers; everything is ciphertext or OS
randomness, so the file carries no identifiable structure):

    [16 B salt][outer region: length-prefixed AEAD blob, random padded]
                [random filler][hidden blob at password-derived offset]

The hidden offset is derived from the hidden password and the salt, so a
wrong password cannot even locate the blob.  The outer region holds decoy
data and opens with the outer password.  Both regions use the Lifox native
AEAD (ChaCha20 + Poly1305).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from pathlib import Path

from . import lifox

SALT_SIZE = 16
LEN_SIZE = 4
OUTER_CAP = 1 << 20          # fixed outer region, 1 MiB
MIN_CARRIER = 4 << 20        # 4 MiB
MAX_PAYLOAD = 1 << 20


def _derive(password: bytes, salt: bytes, info: bytes) -> bytes:
    """Argon2id when available, PBKDF2-SHA256 otherwise."""
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        return Argon2id(salt=salt, length=32, iterations=3, lanes=4,
                        memory_cost=64 * 1024).derive(password + info)
    except Exception:
        return hashlib.pbkdf2_hmac("sha256", password + info, salt, 600_000)


def _offset(hidden_key: bytes, span: int) -> int:
    digest = hmac.new(hidden_key, b"LFX-hidden-offset", hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") % span


def _fill(handle, count: int, progress=None, done: int = 0, total: int = 0):
    remaining = count
    while remaining > 0:
        block = os.urandom(min(1 << 20, remaining))
        handle.write(block)
        remaining -= len(block)
        if progress is not None:
            progress(done + (count - remaining), total)


def _seal(key: bytes, ad: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(24)
    return nonce + lifox.aead_seal(key, nonce, ad, plaintext)


def _open(key: bytes, ad: bytes, blob: bytes) -> bytes:
    if len(blob) < 24 + 16:
        raise ValueError("blob too short")
    return lifox.aead_open(key, blob[:24], ad, blob[24:])


def create_hidden_volume(carrier: str, size: int, outer_password: bytes,
                         hidden_password: bytes, payload: bytes,
                         decoy: bytes = b"", progress=None) -> dict:
    if size < MIN_CARRIER:
        raise ValueError(f"carrier must be at least {MIN_CARRIER} bytes")
    if not hidden_password or not outer_password:
        raise ValueError("both passwords are required")
    if outer_password == hidden_password:
        raise ValueError("outer and hidden passwords must differ")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload too large")
    target = Path(carrier)
    salt = os.urandom(SALT_SIZE)
    outer_key = _derive(outer_password, salt, b"outer")
    hidden_key = _derive(hidden_password, salt, b"hidden")
    outer_blob = _seal(outer_key, b"LFX-outer", decoy)
    hidden_blob = _seal(hidden_key, b"LFX-hidden", payload)
    if LEN_SIZE + len(outer_blob) > OUTER_CAP:
        raise ValueError("decoy too large for outer region")
    start = SALT_SIZE + OUTER_CAP
    span = size - start - LEN_SIZE - (40 + MAX_PAYLOAD)
    if span <= 0:
        raise ValueError("carrier too small for payload")
    hidden_at = start + _offset(hidden_key, span)
    started = time.time()
    with open(target, "wb") as handle:
        handle.write(salt)
        handle.write(struct.pack(">I", len(outer_blob)))
        handle.write(outer_blob)
        pad = OUTER_CAP - LEN_SIZE - len(outer_blob)
        if pad > 0:
            handle.write(os.urandom(pad))
        _fill(handle, size - start, progress=progress, done=start, total=size)
        handle.seek(hidden_at)
        handle.write(struct.pack(">I", len(hidden_blob)))
        handle.write(hidden_blob)
        handle.flush()
        os.fsync(handle.fileno())
    return {
        "carrier": str(target),
        "size": size,
        "outer_region": OUTER_CAP,
        "hidden_offset": hidden_at,
        "payload_size": len(payload),
        "pfr_health": "pass" if lifox.pfr_health(_sample(target)) else "fail",
        "elapsed_ms": round((time.time() - started) * 1000),
    }


def _sample(path: Path) -> bytes:
    with open(path, "rb") as handle:
        handle.seek(SALT_SIZE)
        return handle.read(1 << 16)


def _read_blob(handle, at: int) -> bytes:
    handle.seek(at)
    raw = handle.read(LEN_SIZE)
    if len(raw) != LEN_SIZE:
        raise ValueError("truncated carrier")
    (length,) = struct.unpack(">I", raw)
    if length == 0 or length > (1 << 30):
        raise ValueError("invalid blob length")
    blob = handle.read(length)
    if len(blob) != length:
        raise ValueError("truncated blob")
    return blob


def _context(carrier: str, password: bytes, info: bytes):
    target = Path(carrier)
    size = target.stat().st_size
    with open(target, "rb") as handle:
        salt = handle.read(SALT_SIZE)
        if len(salt) != SALT_SIZE:
            raise ValueError("carrier too small")
        key = _derive(password, salt, info)
    return target, size, key


def open_hidden_volume(carrier: str, hidden_password: bytes) -> bytes:
    target, size, key = _context(carrier, hidden_password, b"hidden")
    start = SALT_SIZE + OUTER_CAP
    span = size - start - LEN_SIZE - (40 + MAX_PAYLOAD)
    if span <= 0:
        raise ValueError("carrier too small")
    at = start + _offset(key, span)
    with open(target, "rb") as handle:
        blob = _read_blob(handle, at)
    return _open(key, b"LFX-hidden", blob)


def open_outer_volume(carrier: str, outer_password: bytes) -> bytes:
    target, _size, key = _context(carrier, outer_password, b"outer")
    with open(target, "rb") as handle:
        blob = _read_blob(handle, SALT_SIZE)
    return _open(key, b"LFX-outer", blob)

