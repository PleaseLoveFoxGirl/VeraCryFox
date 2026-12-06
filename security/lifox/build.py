"""Build the Lifox native core (portable C) used by the Tkinter front end.

Usage: python security/lifox/build.py
Produces src/Tkinter/cipherext/_lifox_security.dll (Windows) or .so (Unix).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "cipherext"


def compiler() -> str:
    for name in ("cc", "gcc", "clang"):
        if shutil.which(name):
            return name
    raise SystemExit("no C compiler found (cc/gcc/clang)")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    cc = compiler()
    tag = sys.platform
    if tag.startswith("win"):
        out = OUT / "_lifox_security.dll"
        extra = ["-shared", "-ladvapi32"]
    else:
        out = OUT / "_lifox_security.so"
        extra = ["-shared", "-fPIC"]
    src = [
        ROOT / "math" / "lifox" / "lifox_math.c",
        ROOT / "security" / "lifox" / "lifox_security.c",
        ROOT / "security" / "lifox" / "lifox_capi.c",
    ]
    cmd = [cc, "-O2", "-std=c11", "-Wall", "-Wextra",
           "-I", str(ROOT / "math" / "lifox"),
           "-I", str(ROOT / "security" / "lifox"), *extra,
           *map(str, src), "-o", str(out)]
    print(" ".join(cmd))
    subprocess.run(cmd, check=True)
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

