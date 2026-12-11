"""Integration checks for the Lifox core inside CipherExt.

Run: python Tests/test_lifox_integration.py
Exits non-zero on the first failed check.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cipherext import hidden, lifox, wipe  # noqa: E402

FAILURES = []


def check(name: str, condition: bool, detail: str = "") -> None:
    status = "PASS" if condition else "FAIL"
    print(f"{status} {name}" + (f" ({detail})" if detail else ""))
    if not condition:
        FAILURES.append(name)


def main() -> int:
    check("native core available", lifox.available(), lifox.load_error())
    check("selftest", lifox.selftest() == 0)

    key, nonce = os.urandom(32), os.urandom(24)
    blob = lifox.aead_seal(key, nonce, b"ad", b"payload")
    check("aead roundtrip", lifox.aead_open(key, nonce, b"ad", blob) == b"payload")
    try:
        lifox.aead_open(key, nonce, b"ad", blob[:-1] + bytes([blob[-1] ^ 1]))
        check("aead tamper rejected", False)
    except lifox.LifoxError:
        check("aead tamper rejected", True)

    check("pfr random accepted", lifox.pfr_health(os.urandom(8192)))
    check("pfr structured rejected", not lifox.pfr_health(bytes(8192)))

    data = bytes(range(256)) * 64
    summary = lifox.integrity_digest(data)
    ok, offset = lifox.integrity_verify(data, summary)
    check("integrity intact", ok and offset is None)
    damaged = bytearray(data)
    damaged[10000] ^= 0x5A
    ok, offset = lifox.integrity_verify(bytes(damaged), summary)
    check("integrity damage located", not ok and offset is not None, f"offset={offset}")

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "wipe.bin"
        target.write_bytes(b"secret" * 1000)
        report = wipe.secure_wipe(str(target), passes=2, chunk=8192)
        check("wipe truncates", target.stat().st_size == 0 and report["randomness"] == "OS CSPRNG")

        carrier = Path(tmp) / "carrier.bin"
        payload = Path(tmp) / "payload.bin"
        payload.write_bytes(b"top secret hidden data" * 64)
        report = hidden.create_hidden_volume(
            str(carrier), 4 << 20, b"outer-pass", b"hidden-pass",
            payload.read_bytes(), decoy=b"decoy file content")
        check("hidden volume created", carrier.stat().st_size == 4 << 20)
        check("carrier passes PFR", report["pfr_health"] == "pass")
        check("hidden payload recovered",
              hidden.open_hidden_volume(str(carrier), b"hidden-pass") == payload.read_bytes())
        check("outer payload recovered",
              hidden.open_outer_volume(str(carrier), b"outer-pass") == b"decoy file content")
        try:
            hidden.open_hidden_volume(str(carrier), b"wrong-pass")
            check("wrong password rejected", False)
        except Exception:
            check("wrong password rejected", True)

    try:
        import demo_gui  # noqa: F401
        check("gui module imports", True)
    except ModuleNotFoundError as exc:
        check("gui module imports", False, str(exc))

    print(f"\n{'ALL CHECKS PASSED' if not FAILURES else 'FAILED: ' + ', '.join(FAILURES)}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())

