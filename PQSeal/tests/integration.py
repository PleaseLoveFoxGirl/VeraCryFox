#!/usr/bin/env python3
import os
import pathlib
import random
import stat
import subprocess
import sys
import tempfile

BIN = pathlib.Path(sys.argv[1]).resolve()
PASS = b"correct horse battery staple\n"


def run(args, passphrase=None, ok=True):
    p = subprocess.run([str(BIN), *map(str, args)], input=passphrase,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
    if ok and p.returncode != 0:
        raise AssertionError(f"command failed: {args}\n{p.stderr.decode(errors='replace')}")
    if not ok and p.returncode == 0:
        raise AssertionError(f"invalid operation succeeded: {args}")
    return p


def keygen(prefix, password=PASS):
    run(["keygen", "--out-prefix", prefix, "--passphrase-fd", "0"], password)


def open_file(identity, source, target, password=PASS, ok=True):
    return run(["open", "--identity", identity, "--passphrase-fd", "0", source, target], password, ok)


def main():
    with tempfile.TemporaryDirectory(prefix="pqseal-test-") as td:
        root = pathlib.Path(td)
        keygen(root / "alice")
        keygen(root / "mallory")
        pub, sec = root / "alice.pub", root / "alice.sec"
        assert stat.S_IMODE(sec.stat().st_mode) == 0o600
        sizes = [0, 1, 65535, 65536, 65537, 300123]
        for size in sizes:
            plain = root / f"plain-{size}"
            sealed = root / f"sealed-{size}"
            restored = root / f"restored-{size}"
            plain.write_bytes(os.urandom(size))
            run(["seal", "--recipient", pub, plain, sealed])
            open_file(sec, sealed, restored)
            assert restored.read_bytes() == plain.read_bytes(), size

        original = root / "plain-300123"
        sealed = root / "sealed-300123"
        ciphertext = bytearray(sealed.read_bytes())
        offsets = [0, 8, 12, 16, 24, 40, 52, 84, 1171, 1172, len(ciphertext) - 1]
        for i, offset in enumerate(offsets):
            changed = bytearray(ciphertext)
            changed[offset] ^= 1
            bad = root / f"bad-{offset}"
            bad.write_bytes(changed)
            out = root / f"bad-output-{i}"
            open_file(sec, bad, out, ok=False)
            assert not out.exists()

        truncated = root / "truncated"
        truncated.write_bytes(ciphertext[:-1])
        open_file(sec, truncated, root / "truncated.out", ok=False)
        trailing = root / "trailing"
        trailing.write_bytes(ciphertext + b"X")
        open_file(sec, trailing, root / "trailing.out", ok=False)

        reordered = root / "reordered"
        stride = 65536 + 16
        reordered.write_bytes(ciphertext[:1172] + ciphertext[1172 + stride:1172 + 2 * stride] +
                              ciphertext[1172:1172 + stride] + ciphertext[1172 + 2 * stride:])
        open_file(sec, reordered, root / "reordered.out", ok=False)
        open_file(sec, sealed, root / "wrong-password.out", b"wrong password value\n", ok=False)
        open_file(root / "mallory.sec", sealed, root / "wrong-key.out", ok=False)

        protected = root / "protected"
        protected.write_bytes(b"do not replace")
        open_file(sec, sealed, protected, ok=False)
        assert protected.read_bytes() == b"do not replace"

        rng = random.Random(20261208)
        for i in range(12):
            changed = bytearray(ciphertext)
            pos = rng.randrange(len(changed))
            changed[pos] ^= 1 << rng.randrange(8)
            bad = root / f"fuzz-{i}"
            bad.write_bytes(changed)
            out = root / f"fuzz-output-{i}"
            open_file(sec, bad, out, ok=False)
            assert not out.exists()
        print("integration: PASS (round trips, tamper, truncation, reorder, wrong keys, no-overwrite, fuzz)")


if __name__ == "__main__":
    main()
