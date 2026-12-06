"""ctypes binding for the Lifox native core (math/lifox + security/lifox).

The library is optional: every caller checks ``available()`` first and the
GUI reports a clear error instead of failing silently.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_LIBNAMES = ("_lifox_security.dll", "_lifox_security.so")

_lib = None
_load_error = ""


def _candidates():
    env = os.environ.get("CIPHEREXT_LIFOX_LIB")
    if env:
        yield Path(env)
    for name in _LIBNAMES:
        yield _HERE / name


def _load():
    global _lib, _load_error
    if _lib is not None or _load_error:
        return
    for path in _candidates():
        try:
            if not path.exists():
                continue
            lib = ctypes.CDLL(str(path))
            _bind(lib)
            _lib = lib
            return
        except OSError as exc:  # pragma: no cover - platform specific
            _load_error = str(exc)
    if _lib is None and not _load_error:
        _load_error = "native core not built; run python security/lifox/build.py"


def _bind(lib):
    u8p = ctypes.POINTER(ctypes.c_uint8)
    lib.lifox_py_version.restype = ctypes.c_int
    lib.lifox_py_selftest.restype = ctypes.c_int
    lib.lifox_py_pfr_health.argtypes = [u8p, ctypes.c_size_t]
    lib.lifox_py_pfr_health.restype = ctypes.c_int
    lib.lifox_py_pfr_energy.argtypes = [u8p, ctypes.c_size_t]
    lib.lifox_py_pfr_energy.restype = ctypes.c_uint64
    lib.lifox_py_aead_seal.argtypes = [u8p, u8p, u8p, ctypes.c_size_t,
                                       u8p, ctypes.c_size_t, u8p,
                                       ctypes.c_size_t,
                                       ctypes.POINTER(ctypes.c_size_t)]
    lib.lifox_py_aead_seal.restype = ctypes.c_int
    lib.lifox_py_aead_open.argtypes = [u8p, u8p, u8p, ctypes.c_size_t,
                                       u8p, ctypes.c_size_t, u8p,
                                       ctypes.c_size_t,
                                       ctypes.POINTER(ctypes.c_size_t)]
    lib.lifox_py_aead_open.restype = ctypes.c_int
    lib.lifox_py_integrity_digest.argtypes = [u8p, ctypes.c_size_t,
                                              ctypes.c_uint32, u8p]
    lib.lifox_py_integrity_digest.restype = ctypes.c_int
    lib.lifox_py_integrity_verify.argtypes = [u8p, ctypes.c_size_t,
                                              ctypes.c_uint32, u8p,
                                              ctypes.POINTER(ctypes.c_size_t)]
    lib.lifox_py_integrity_verify.restype = ctypes.c_int
    lib.lifox_py_sha256.argtypes = [u8p, ctypes.c_size_t, u8p]
    lib.lifox_py_sha256.restype = ctypes.c_int


class LifoxError(RuntimeError):
    def __init__(self, code: int, what: str):
        super().__init__(f"{what} failed (code {code})")
        self.code = code


def available() -> bool:
    _load()
    return _lib is not None


def load_error() -> str:
    _load()
    return _load_error


def _buf(data: bytes):
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data) if data else None


def selftest() -> int:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    return _lib.lifox_py_selftest()


def version() -> str:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    v = _lib.lifox_py_version()
    return f"{(v >> 16) & 0xff}.{(v >> 8) & 0xff}.{v & 0xff}"


def pfr_health(data: bytes) -> bool:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    return _lib.lifox_py_pfr_health(_buf(data), len(data)) == 0


def pfr_energy(data: bytes) -> int:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    return _lib.lifox_py_pfr_energy(_buf(data), len(data))


def aead_seal(key: bytes, nonce: bytes, ad: bytes, plaintext: bytes) -> bytes:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    out = (ctypes.c_uint8 * (len(plaintext) + 16))()
    n = ctypes.c_size_t(0)
    rc = _lib.lifox_py_aead_seal(_buf(key), _buf(nonce), _buf(ad), len(ad),
                                 _buf(plaintext), len(plaintext), out,
                                 len(out), ctypes.byref(n))
    if rc:
        raise LifoxError(rc, "aead_seal")
    return bytes(out[:n.value])


def aead_open(key: bytes, nonce: bytes, ad: bytes, blob: bytes) -> bytes:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    out = (ctypes.c_uint8 * max(len(blob), 16))()
    n = ctypes.c_size_t(0)
    rc = _lib.lifox_py_aead_open(_buf(key), _buf(nonce), _buf(ad), len(ad),
                                 _buf(blob), len(blob), out, len(out),
                                 ctypes.byref(n))
    if rc:
        raise LifoxError(rc, "aead_open")
    return bytes(out[:n.value])


def integrity_digest(data: bytes, chunk: int = 4096) -> bytes:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    out = (ctypes.c_uint8 * 60)()
    rc = _lib.lifox_py_integrity_digest(_buf(data), len(data), chunk, out)
    if rc:
        raise LifoxError(rc, "integrity_digest")
    return bytes(out)


def integrity_verify(data: bytes, summary: bytes, chunk: int = 4096):
    """Return (ok, damage_offset). damage_offset is None when unknown."""
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    off = ctypes.c_size_t(0)
    rc = _lib.lifox_py_integrity_verify(_buf(data), len(data), chunk,
                                        _buf(summary), ctypes.byref(off))
    if rc == 0:
        return True, None
    if rc == -2:
        value = off.value
        return False, (None if value == (1 << 64) - 1 else int(value))
    raise LifoxError(rc, "integrity_verify")


def sha256(data: bytes) -> bytes:
    _load()
    if _lib is None:
        raise LifoxError(-1, load_error())
    out = (ctypes.c_uint8 * 32)()
    rc = _lib.lifox_py_sha256(_buf(data), len(data), out)
    if rc:
        raise LifoxError(rc, "sha256")
    return bytes(out)
