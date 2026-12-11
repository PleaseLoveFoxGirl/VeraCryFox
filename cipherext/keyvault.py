"""Authenticated, encrypted keyfile vault with atomic local persistence."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import lifox

_MAGIC = b"VCFXKV01"
_HEADER = struct.Struct(">8s16s24sI")
_MAX_VAULT_SIZE = 256 << 20
_MAX_KEYFILE_SIZE = 64 << 20
_DEFAULT_ITERATIONS = 600_000


def _password_bytes(password: bytes | str) -> bytes:
    value = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    if not value:
        raise ValueError("vault password must not be empty")
    if len(value) > 4096:
        raise ValueError("vault password is too long")
    return value


def _atomic_write(path: Path, data: bytes, overwrite: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not overwrite and path.exists():
        raise FileExistsError(str(path))
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".tmp-", dir=str(path.parent))
    try:
        os.chmod(temporary, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if not overwrite and path.exists():
            raise FileExistsError(str(path))
        os.replace(temporary, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


class KeyVault:
    def __init__(self, path: str, password: bytes | str, create: bool = False,
                 iterations: int = _DEFAULT_ITERATIONS) -> None:
        self.path = Path(path)
        self._password = _password_bytes(password)
        self._lock = threading.RLock()
        self._entries: dict[str, dict] = {}
        if not 100_000 <= iterations <= 100_000_000:
            raise ValueError("KDF iterations must be 100000..100000000")
        self._iterations = iterations
        self._salt = os.urandom(16)
        if create:
            if self.path.exists():
                raise FileExistsError(str(self.path))
            self._save()
        else:
            self._load()

    def _key(self, salt: bytes, iterations: int) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", self._password, salt, iterations, dklen=32)

    def _load(self) -> None:
        raw = self.path.read_bytes()
        if len(raw) < _HEADER.size + 16 or len(raw) > _MAX_VAULT_SIZE:
            raise ValueError("invalid or oversized key vault")
        magic, salt, nonce, iterations = _HEADER.unpack(raw[:_HEADER.size])
        if magic != _MAGIC or not 100_000 <= iterations <= 100_000_000:
            raise ValueError("unsupported key vault format")
        header = raw[:_HEADER.size]
        try:
            plaintext = lifox.aead_open(self._key(salt, iterations), nonce, header, raw[_HEADER.size:])
            payload = json.loads(plaintext.decode("utf-8"))
            if payload.get("version") != 1 or not isinstance(payload.get("entries"), list):
                raise ValueError
            entries = {}
            for item in payload["entries"]:
                identifier = item["id"]
                if not isinstance(identifier, str) or identifier in entries:
                    raise ValueError
                data = base64.b64decode(item["data"], validate=True)
                if len(data) > _MAX_KEYFILE_SIZE:
                    raise ValueError
                if hashlib.sha256(data).hexdigest() != item["sha256"]:
                    raise ValueError
                item["size"] = len(data)
                entries[identifier] = item
        except Exception as exc:
            raise ValueError("invalid vault password or corrupted key vault") from exc
        self._salt = salt
        self._iterations = iterations
        self._entries = entries

    def _save(self) -> None:
        payload = {"version": 1, "entries": list(self._entries.values())}
        plaintext = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(24)
        header = _HEADER.pack(_MAGIC, self._salt, nonce, self._iterations)
        ciphertext = lifox.aead_seal(self._key(self._salt, self._iterations),
                                     nonce, header, plaintext)
        _atomic_write(self.path, header + ciphertext)

    @staticmethod
    def _public(item: dict) -> dict:
        return {key: item[key] for key in ("id", "name", "created", "size", "sha256")}

    def list(self) -> list[dict]:
        with self._lock:
            return [self._public(item) for item in self._entries.values()]

    def get(self, identifier: str) -> bytes:
        with self._lock:
            try:
                return base64.b64decode(self._entries[identifier]["data"], validate=True)
            except KeyError as exc:
                raise KeyError("keyfile entry not found") from exc

    def add(self, name: str, data: bytes) -> str:
        name = name.strip()
        if not name or len(name) > 128 or "\x00" in name:
            raise ValueError("keyfile name must be 1..128 characters")
        if not data or len(data) > _MAX_KEYFILE_SIZE:
            raise ValueError("keyfile must be 1..67108864 bytes")
        with self._lock:
            if any(item["name"].casefold() == name.casefold() for item in self._entries.values()):
                raise ValueError("a keyfile with this name already exists")
            identifier = uuid.uuid4().hex
            self._entries[identifier] = {
                "id": identifier,
                "name": name,
                "created": datetime.now(timezone.utc).isoformat(),
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "data": base64.b64encode(data).decode("ascii"),
            }
            try:
                self._save()
            except Exception:
                del self._entries[identifier]
                raise
            return identifier

    def import_file(self, source: str, name: str | None = None) -> str:
        path = Path(source)
        if not path.is_file():
            raise FileNotFoundError(source)
        if path.stat().st_size > _MAX_KEYFILE_SIZE:
            raise ValueError("keyfile is too large")
        return self.add(name or path.name, path.read_bytes())

    def export_file(self, identifier: str, destination: str, overwrite: bool = False) -> dict:
        data = self.get(identifier)
        target = Path(destination)
        _atomic_write(target, data, overwrite=overwrite)
        return {"path": str(target), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def remove(self, identifier: str) -> None:
        with self._lock:
            if identifier not in self._entries:
                raise KeyError("keyfile entry not found")
            previous = self._entries[identifier]
            del self._entries[identifier]
            try:
                self._save()
            except Exception:
                self._entries[identifier] = previous
                raise

    def change_password(self, new_password: bytes | str) -> None:
        with self._lock:
            previous_password, previous_salt = self._password, self._salt
            self._password = _password_bytes(new_password)
            self._salt = os.urandom(16)
            try:
                self._save()
            except Exception:
                self._password, self._salt = previous_password, previous_salt
                raise
