from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cipherext import lifox  # noqa: E402
from cipherext.entropy import EntropyCollector, generate_keyfile  # noqa: E402
from cipherext.keyvault import KeyVault  # noqa: E402
from cipherext.wipe import available_algorithms, resolve_plan, secure_wipe  # noqa: E402


class WipeTests(unittest.TestCase):
    def test_plans(self):
        self.assertEqual(len(resolve_plan("dod3")), 3)
        self.assertEqual(len(resolve_plan("schneier7")), 7)
        self.assertEqual(len(resolve_plan("gutmann")), 35)
        self.assertEqual(len(resolve_plan("zero,aa55,random", passes=8)), 8)
        self.assertIn("gutmann", available_algorithms())
        with self.assertRaises(ValueError):
            resolve_plan("not-a-mode")

    def test_verified_combination_and_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.bin"
            target.write_bytes(os.urandom(32768) + b"secret")
            report = secure_wipe(str(target), passes=5, chunk=4096,
                                 algorithms="zero,aa55,random", verify=True)
            self.assertEqual(report["passes"], 5)
            self.assertTrue(report["verified"])
            self.assertEqual(target.stat().st_size, 0)
            target.write_bytes(b"delete me")
            secure_wipe(str(target), passes=1, algorithms="zero", delete=True)
            self.assertFalse(target.exists())


class EntropyTests(unittest.TestCase):
    def test_events_and_keyfile(self):
        collector = EntropyCollector()
        for index in range(40):
            collector.add_mouse_motion(index, index * 3)
            collector.add_key_event(index % 26)
        first = collector.generate(64)
        second = collector.generate(64)
        self.assertEqual(len(first), 64)
        self.assertNotEqual(first, second)
        self.assertGreater(collector.event_credits, 0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "interactive.key"
            report = generate_keyfile(str(path), collector, length=128)
            self.assertEqual(path.stat().st_size, 128)
            self.assertEqual(report["mouse_events"], 40)
            with self.assertRaises(FileExistsError):
                generate_keyfile(str(path), collector)


class VaultTests(unittest.TestCase):
    def test_lifecycle_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.vcfv"
            vault = KeyVault(str(path), "correct horse", create=True)
            identifier = vault.add("primary", b"key material" * 100)
            self.assertEqual(len(vault.list()), 1)
            self.assertNotIn("data", vault.list()[0])
            with self.assertRaises(ValueError):
                vault.add("PRIMARY", b"duplicate")

            exported = Path(tmp) / "exported.key"
            vault.export_file(identifier, str(exported))
            self.assertEqual(exported.read_bytes(), b"key material" * 100)

            reopened = KeyVault(str(path), "correct horse")
            self.assertEqual(reopened.get(identifier), b"key material" * 100)
            with self.assertRaises(ValueError):
                KeyVault(str(path), "wrong password")

            raw = bytearray(path.read_bytes())
            raw[-1] ^= 1
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                KeyVault(str(path), "correct horse")

    def test_change_password_and_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keys.vcfv"
            vault = KeyVault(str(path), b"old", create=True)
            identifier = vault.add("key", os.urandom(64))
            vault.change_password(b"new")
            self.assertEqual(KeyVault(str(path), b"new").get(identifier), vault.get(identifier))
            with self.assertRaises(ValueError):
                KeyVault(str(path), b"old")
            vault.remove(identifier)
            self.assertEqual(vault.list(), [])


if __name__ == "__main__":
    if not lifox.available():
        raise SystemExit(lifox.load_error())
    unittest.main()
