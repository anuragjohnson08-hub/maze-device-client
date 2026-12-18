#!/usr/bin/env python3
"""Standalone device client and owner console for the Maze firewall contract.

The module uses only the Python standard library.  Post-quantum key operations
are delegated to ``crypto_core.py`` through :class:`CryptoCoreBackend`; when a
real backend is unavailable, production key operations fail closed instead of
silently falling back to weaker cryptography.

Signed request payloads use canonical compact JSON:
``json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)``
encoded as UTF-8.  Private keys and the vault passphrase never leave this
process and are never included in wire payloads.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib
import ipaddress
import json
import os
import platform
import re
import secrets
import stat
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

__all__ = [
    "ApiError",
    "ClientIdentity",
    "CryptoBackend",
    "CryptoCoreBackend",
    "CryptoUnavailable",
    "DeviceClient",
    "KeyPair",
    "MazeClientError",
    "NetworkError",
    "ProtocolError",
    "Vault",
    "VaultError",
    "canonical_json",
    "compute_hardware_fingerprint",
]

VERSION = 1
PASSPHRASE_ENV = "MAZE_CLIENT_PASSPHRASE"
VAULT_ENV = "MAZE_CLIENT_VAULT"
DEFAULT_VAULT_PATH = Path.home() / ".maze_client" / "vault.json"

MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 30 * 24 * 60 * 60
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_VAULT_BYTES = 1024 * 1024
MAX_KEY_BYTES = 64 * 1024
HTTP_TIMEOUT_SECONDS = 15.0
DEFAULT_KDF_ITERATIONS = 600_000
MIN_KDF_ITERATIONS = 100_000
MAX_KDF_ITERATIONS = 10_000_000

_SCOPE_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_\-+/=.~]{16,512}$")
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_DEVICE_ID_RE = re.compile(r"^dev_[0-9a-f]{24}$")
_ACCESS_KEY_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{16,4096}$")


class MazeClientError(Exception):
    """Base error for all client failures."""


class CryptoUnavailable(MazeClientError):
    """No usable post-quantum crypto backend is installed."""


class VaultError(MazeClientError):
    """The local vault cannot be opened or safely stored."""


class ProtocolError(MazeClientError):
    """The server returned a response that violates the device contract."""


class NetworkError(MazeClientError):
    """The request could not be completed at the transport layer."""


class ApiError(MazeClientError):
    """The server rejected the request with a non-2xx response."""

    def __init__(self, status: int, message: str, code: str | None = None):
        self.status = status
        self.code = code
        self.message = message
        detail = f"HTTP {status}: {message}" if message else f"HTTP {status}"
        if code:
            detail = f"{detail} ({code})"
        super().__init__(detail)


# ---------------------------------------------------------------------------
# Cryptography adapter
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyPair:
    public_key: bytes
    private_key: bytes


class CryptoBackend(Protocol):
    """Minimal adapter implemented by crypto_core-backed or test backends."""

    def generate_ml_dsa_65(self) -> KeyPair: ...

    def sign_ml_dsa_65(self, private_key: bytes, message: bytes) -> bytes: ...

    def generate_ml_kem_768(self) -> KeyPair: ...


def _as_bytes(value: Any, label: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise CryptoUnavailable(f"crypto backend returned a non-bytes {label}")


def _extract_keypair(result: Any, label: str) -> KeyPair:
    if isinstance(result, KeyPair):
        public_key, private_key = result.public_key, result.private_key
    elif isinstance(result, Mapping):
        public_key = result.get("public_key", result.get("public"))
        private_key = result.get("private_key", result.get("secret_key", result.get("secret")))
    elif isinstance(result, (tuple, list)) and len(result) == 2:
        public_key, private_key = result
    elif hasattr(result, "public_key") and hasattr(result, "private_key"):
        public_key, private_key = result.public_key, result.private_key
    else:
        raise CryptoUnavailable(f"unsupported {label} keypair result")
    pub = _as_bytes(public_key, f"{label} public key")
    priv = _as_bytes(private_key, f"{label} private key")
    if not pub or not priv:
        raise CryptoUnavailable(f"crypto backend returned an empty {label} key")
    return KeyPair(pub, priv)


class CryptoCoreBackend:
    """Adapter over the server repository's ``crypto_core`` module.

    The firewall repository has used a few naming variants for its ML-DSA and
    ML-KEM helpers, so this adapter resolves the common explicit names and
    verifies every result before it is used.  It never invents a keypair.
    """

    _DSA_KEYGEN_NAMES = (
        "generate_ml_dsa_65_keypair",
        "ml_dsa_65_keypair",
        "ml_dsa_65_generate_keypair",
        "generate_ml_dsa_keypair",
        "generate_dilithium_keypair",
        "dilithium_keypair",
    )
    _DSA_SIGN_NAMES = (
        "sign_ml_dsa_65",
        "ml_dsa_65_sign",
        "ml_dsa_65_sign_message",
        "sign_ml_dsa",
        "dilithium_sign",
        "sign_message",
    )
    _KEM_KEYGEN_NAMES = (
        "generate_ml_kem_768_keypair",
        "ml_kem_768_keypair",
        "ml_kem_768_generate_keypair",
        "generate_ml_kem_keypair",
        "generate_kyber_keypair",
        "kyber_keypair",
    )

    def __init__(self, module: Any | None = None):
        if module is None:
            try:
                module = importlib.import_module("crypto_core")
            except (ImportError, OSError) as exc:
                raise CryptoUnavailable(
                    "crypto_core is unavailable; install the Maze server crypto "
                    "module or inject a CryptoBackend explicitly"
                ) from exc
        self._module = module
        self._dsa_keygen = self._resolve(self._DSA_KEYGEN_NAMES, "ML-DSA-65 keygen")
        self._dsa_sign = self._resolve(self._DSA_SIGN_NAMES, "ML-DSA-65 signing")
        self._kem_keygen = self._resolve(self._KEM_KEYGEN_NAMES, "ML-KEM-768 keygen")

    def _resolve(self, names: Sequence[str], purpose: str):
        for name in names:
            candidate = getattr(self._module, name, None)
            if callable(candidate):
                return candidate
        raise CryptoUnavailable(f"crypto_core does not expose a {purpose} helper")

    def generate_ml_dsa_65(self) -> KeyPair:
        try:
            result = self._dsa_keygen()
        except Exception as exc:  # backend failures must fail closed
            raise CryptoUnavailable("ML-DSA-65 key generation failed") from exc
        return _extract_keypair(result, "ML-DSA-65")

    def sign_ml_dsa_65(self, private_key: bytes, message: bytes) -> bytes:
        if not private_key or not isinstance(message, (bytes, bytearray)):
            raise CryptoUnavailable("invalid ML-DSA-65 signing input")
        try:
            signature = self._dsa_sign(private_key, bytes(message))
        except Exception as exc:
            raise CryptoUnavailable("ML-DSA-65 signing failed") from exc
        sig = _as_bytes(signature, "ML-DSA-65 signature")
        if not sig:
            raise CryptoUnavailable("crypto backend returned an empty signature")
        return sig

    def generate_ml_kem_768(self) -> KeyPair:
        try:
            result = self._kem_keygen()
        except Exception as exc:
            raise CryptoUnavailable("ML-KEM-768 key generation failed") from exc
        return _extract_keypair(result, "ML-KEM-768")


# ---------------------------------------------------------------------------
# Privacy-safe hardware identity
# ---------------------------------------------------------------------------


def _read_text_file(path: str, *, max_bytes: int = 256) -> str | None:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError:
        return None
    if not raw or len(raw) > max_bytes:
        return None
    try:
        value = raw.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        return None
    return value or None


def _windows_machine_guid() -> str | None:
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
        ) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
    except OSError:
        return None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _os_machine_source() -> str:
    system = platform.system()
    if system == "Windows":
        return _windows_machine_guid() or ""
    if system == "Linux":
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            value = _read_text_file(path)
            if value:
                return value
        return ""
    if system == "Darwin":
        # Avoid invoking subprocesses on the hot path; node + hardware model
        # together with the OS account domain are stable enough as a fallback.
        return ""
    return ""


@dataclass(frozen=True)
class _HardwareSources:
    system: str
    node: str
    machine: str
    os_machine_id: str
    username: str


def _collect_hardware_sources() -> _HardwareSources:
    try:
        username = os.environ.get("USER") or os.environ.get("USERNAME") or ""
    except Exception:
        username = ""
    return _HardwareSources(
        system=platform.system() or "",
        node=platform.node() or "",
        machine=platform.machine() or "",
        os_machine_id=_os_machine_source(),
        username=username,
    )


def compute_hardware_fingerprint(sources: _HardwareSources | None = None) -> str:
    """Return a stable SHA-256 fingerprint without exposing raw identifiers.

    Inputs are length-prefixed before hashing so boundaries between fields are
    unambiguous.  The result is lower-case hex suitable for wire payloads and
    cannot be reversed to the underlying machine identifiers by the server.
    """

    src = sources or _collect_hardware_sources()
    digest = hashlib.sha256(b"maze-hardware-fingerprint-v1")
    for field in (src.system, src.node, src.machine, src.os_machine_id, src.username):
        value = field.encode("utf-8", errors="surrogatepass")
        digest.update(len(value).to_bytes(4, "big"))
        digest.update(value)
    return digest.hexdigest()


def derive_device_id(fingerprint: str) -> str:
    if not _FINGERPRINT_RE.fullmatch(fingerprint):
        raise ValueError("fingerprint must be 64 lower-case hex characters")
    digest = hashlib.sha256(b"maze-device-id-v1:" + fingerprint.encode("ascii")).hexdigest()
    return f"dev_{digest[:24]}"


# ---------------------------------------------------------------------------
# Local encrypted vault
# ---------------------------------------------------------------------------


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant rejected: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key rejected: {key!r}")
        obj[key] = value
    return obj


def _load_json_strict(data: bytes) -> Any:
    return json.loads(
        data.decode("utf-8"),
        parse_constant=_reject_json_constant,
        object_pairs_hook=_reject_duplicate_keys,
    )


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise VaultError(f"invalid base64 for {label}")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise VaultError(f"invalid base64 for {label}") from exc


def _decode_key(value: Any, label: str) -> bytes:
    decoded = _b64d(value, label)
    if not decoded:
        raise VaultError(f"vault {label} must not be empty")
    if len(decoded) > MAX_KEY_BYTES:
        raise VaultError(f"vault {label} is too large")
    return decoded


def _derive_keys(passphrase: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64
    )
    return material[:32], material[32:]


def _validate_vault_file_mode(st_mode: int) -> None:
    if stat.S_IMODE(st_mode) & 0o077:
        raise VaultError("vault permissions are too open; expected 0600")


def _keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    output = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        chunk = data[offset : offset + len(block)]
        for index, byte in enumerate(chunk):
            output[offset + index] = byte ^ block[index]
        offset += len(chunk)
        counter += 1
    return bytes(output)


def _header_bytes(header: Mapping[str, Any]) -> bytes:
    return canonical_json(header)


@dataclass(frozen=True)
class ClientIdentity:
    device_id: str
    fingerprint: str
    role: str
    scopes: tuple[str, ...]
    dsa_public_key: bytes
    dsa_private_key: bytes
    kem_public_key: bytes
    kem_private_key: bytes
    created_at: str

    @classmethod
    def new(
        cls,
        *,
        fingerprint: str,
        role: str,
        scopes: Sequence[str],
        backend: CryptoBackend,
    ) -> "ClientIdentity":
        if role not in {"owner", "delegated"}:
            raise ValueError("role must be 'owner' or 'delegated'")
        normalized_scopes = normalize_scopes(scopes)
        dsa = backend.generate_ml_dsa_65()
        kem = backend.generate_ml_kem_768()
        if not dsa.public_key or not dsa.private_key or not kem.public_key or not kem.private_key:
            raise CryptoUnavailable("crypto backend generated empty key material")
        return cls(
            device_id=derive_device_id(fingerprint),
            fingerprint=fingerprint,
            role=role,
            scopes=normalized_scopes,
            dsa_public_key=bytes(dsa.public_key),
            dsa_private_key=bytes(dsa.private_key),
            kem_public_key=bytes(kem.public_key),
            kem_private_key=bytes(kem.private_key),
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    def to_payload(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "fingerprint": self.fingerprint,
            "role": self.role,
            "scopes": list(self.scopes),
            "dsa_public_key": _b64e(self.dsa_public_key),
            "dsa_private_key": _b64e(self.dsa_private_key),
            "kem_public_key": _b64e(self.kem_public_key),
            "kem_private_key": _b64e(self.kem_private_key),
            "created_at": self.created_at,
        }

    @classmethod
    def from_payload(cls, payload: Any) -> "ClientIdentity":
        if not isinstance(payload, Mapping):
            raise VaultError("vault identity payload is malformed")
        device_id = payload.get("device_id")
        fingerprint = payload.get("fingerprint")
        role = payload.get("role")
        created_at = payload.get("created_at")
        if not isinstance(device_id, str) or not _DEVICE_ID_RE.fullmatch(device_id):
            raise VaultError("vault contains an invalid device_id")
        if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.fullmatch(fingerprint):
            raise VaultError("vault contains an invalid fingerprint")
        if device_id != derive_device_id(fingerprint):
            raise VaultError("vault device_id does not match fingerprint")
        if not isinstance(role, str) or role not in {"owner", "delegated"}:
            raise VaultError("vault contains an invalid role")
        if not isinstance(created_at, str) or not created_at:
            raise VaultError("vault contains an invalid creation timestamp")
        scopes_raw = payload.get("scopes")
        if not isinstance(scopes_raw, list):
            raise VaultError("vault contains invalid scopes")
        try:
            scopes = normalize_scopes(scopes_raw)
        except ValueError as exc:
            raise VaultError(str(exc)) from exc
        return cls(
            device_id=device_id,
            fingerprint=fingerprint,
            role=role,
            scopes=scopes,
            dsa_public_key=_decode_key(payload.get("dsa_public_key"), "dsa_public_key"),
            dsa_private_key=_decode_key(payload.get("dsa_private_key"), "dsa_private_key"),
            kem_public_key=_decode_key(payload.get("kem_public_key"), "kem_public_key"),
            kem_private_key=_decode_key(payload.get("kem_private_key"), "kem_private_key"),
            created_at=created_at,
        )


class Vault:
    """Encrypted local key vault with authenticated encrypt-then-MAC storage."""

    def __init__(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        passphrase: str | None = None,
        kdf_iterations: int = DEFAULT_KDF_ITERATIONS,
    ):
        if (
            not isinstance(kdf_iterations, int)
            or isinstance(kdf_iterations, bool)
            or kdf_iterations < MIN_KDF_ITERATIONS
            or kdf_iterations > MAX_KDF_ITERATIONS
        ):
            raise VaultError(
                f"kdf_iterations must be between {MIN_KDF_ITERATIONS} and {MAX_KDF_ITERATIONS}"
            )
        env_path = os.environ.get(VAULT_ENV)
        self.path = Path(path if path is not None else (env_path or DEFAULT_VAULT_PATH)).expanduser()
        self._passphrase = passphrase
        self._kdf_iterations = kdf_iterations
        self._lock = threading.RLock()

    def _get_passphrase(self) -> str:
        value = self._passphrase
        if value is None:
            value = os.environ.get(PASSPHRASE_ENV)
        if not value or not value.strip():
            raise VaultError(
                f"{PASSPHRASE_ENV} is not set; refusing to unlock local keys"
            )
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise VaultError("passphrase contains invalid characters") from exc
        return value

    def exists(self) -> bool:
        return self.path.exists()

    def create(
        self,
        identity: ClientIdentity,
        *,
        overwrite: bool = False,
    ) -> None:
        with self._lock:
            if self.exists() and not overwrite:
                raise VaultError(f"vault already exists at {self.path}")
            self._write_identity(identity)

    def load_identity(self) -> ClientIdentity:
        with self._lock:
            return self._read_identity()

    def save_identity(self, identity: ClientIdentity) -> None:
        with self._lock:
            if not self.exists():
                raise VaultError("cannot update a vault that does not exist")
            self._write_identity(identity)

    def _read_identity(self) -> ClientIdentity:
        try:
            info = self.path.lstat()
        except OSError as exc:
            raise VaultError(f"vault does not exist at {self.path}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise VaultError("vault path must be a regular file, not a symlink")
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = -1
        try:
            fd = os.open(self.path, flags)
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise VaultError("vault path must be a regular file")
            if opened.st_size <= 0 or opened.st_size > MAX_VAULT_BYTES:
                raise VaultError("vault file has an invalid size")
            if os.name == "posix":
                _validate_vault_file_mode(opened.st_mode)
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw = handle.read(MAX_VAULT_BYTES + 1)
        except VaultError:
            raise
        except OSError as exc:
            raise VaultError("could not read vault") from exc
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if len(raw) > MAX_VAULT_BYTES:
            raise VaultError("vault file has an invalid size")
        try:
            envelope = _load_json_strict(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise VaultError("vault is not valid JSON") from exc
        identity = self._decrypt_envelope(envelope)
        return identity

    def _decrypt_envelope(self, envelope: Any) -> ClientIdentity:
        if not isinstance(envelope, dict):
            raise VaultError("vault envelope is malformed")
        required = {"version", "kdf", "salt", "nonce", "ciphertext", "mac"}
        if set(envelope.keys()) != required:
            raise VaultError("vault envelope has unexpected fields")
        if envelope.get("version") != VERSION:
            raise VaultError("unsupported vault version")
        passphrase = self._get_passphrase()
        salt = _b64d(envelope.get("salt"), "salt")
        nonce = _b64d(envelope.get("nonce"), "nonce")
        ciphertext = _b64d(envelope.get("ciphertext"), "ciphertext")
        mac = _b64d(envelope.get("mac"), "mac")
        kdf = envelope.get("kdf")
        if not isinstance(kdf, dict) or set(kdf.keys()) != {"name", "iterations", "salt_bytes"}:
            raise VaultError("vault KDF metadata is malformed")
        if kdf.get("name") != "pbkdf2-hmac-sha256":
            raise VaultError("unsupported vault KDF")
        iterations = kdf.get("iterations")
        if (
            not isinstance(iterations, int)
            or isinstance(iterations, bool)
            or iterations < MIN_KDF_ITERATIONS
            or iterations > MAX_KDF_ITERATIONS
        ):
            raise VaultError("vault KDF iteration count is invalid")
        if kdf.get("salt_bytes") != len(salt) or len(salt) < 16:
            raise VaultError("vault salt metadata is invalid")
        if len(nonce) != 16:
            raise VaultError("vault nonce metadata is invalid")
        if len(mac) != 32:
            raise VaultError("vault MAC metadata is invalid")
        enc_key, mac_key = _derive_keys(passphrase, salt, iterations)
        header = {
            "version": VERSION,
            "kdf": kdf,
            "salt": envelope["salt"],
            "nonce": envelope["nonce"],
        }
        expected = hmac.new(
            mac_key, _header_bytes(header) + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, mac):
            raise VaultError("vault authentication failed (wrong passphrase or tampering)")
        plaintext = _keystream_xor(enc_key, nonce, ciphertext)
        try:
            payload = _load_json_strict(plaintext)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise VaultError("vault plaintext is malformed") from exc
        if not isinstance(payload, dict) or payload.get("version") != VERSION:
            raise VaultError("vault payload version is invalid")
        if set(payload.keys()) != {"version", "identity"}:
            raise VaultError("vault payload has unexpected fields")
        return ClientIdentity.from_payload(payload.get("identity"))

    def _write_identity(self, identity: ClientIdentity) -> None:
        passphrase = self._get_passphrase()
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(16)
        enc_key, mac_key = _derive_keys(passphrase, salt, self._kdf_iterations)
        kdf = {
            "name": "pbkdf2-hmac-sha256",
            "iterations": self._kdf_iterations,
            "salt_bytes": len(salt),
        }
        header = {
            "version": VERSION,
            "kdf": kdf,
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
        }
        plaintext = canonical_json(
            {"version": VERSION, "identity": identity.to_payload()}
        )
        ciphertext = _keystream_xor(enc_key, nonce, plaintext)
        mac = hmac.new(
            mac_key, _header_bytes(header) + ciphertext, hashlib.sha256
        ).digest()
        envelope = {
            **header,
            "ciphertext": _b64e(ciphertext),
            "mac": _b64e(mac),
        }
        encoded = (
            json.dumps(envelope, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8")

        parent = self.path.parent
        try:
            if parent.is_symlink():
                raise VaultError("vault directory must not be a symlink")
            try:
                parent_info = parent.lstat()
            except FileNotFoundError:
                parent_info = None
            if parent_info is None:
                parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if parent.is_symlink():
                    raise VaultError("vault directory must not be a symlink")
                if os.name == "posix":
                    os.chmod(parent, 0o700)
            else:
                if stat.S_ISLNK(parent_info.st_mode):
                    raise VaultError("vault directory must not be a symlink")
                if not stat.S_ISDIR(parent_info.st_mode):
                    raise VaultError("vault directory must be a directory")
                if os.name == "posix" and stat.S_IMODE(parent_info.st_mode) & 0o022:
                    raise VaultError(
                        "vault directory must not be writable by group or others"
                    )
        except VaultError:
            raise
        except OSError as exc:
            raise VaultError("could not prepare vault directory") from exc

        try:
            existing = self.path.lstat()
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise VaultError("could not inspect vault path") from exc
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise VaultError("vault path must not be a symlink")
            if not stat.S_ISREG(existing.st_mode):
                raise VaultError("vault path must be a regular file")

        fd = -1
        tmp_path: str | None = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=parent)
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.path)
            tmp_path = None
            if os.name == "posix":
                try:
                    dir_fd = os.open(parent, os.O_RDONLY)
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)
                except OSError:
                    pass
        except OSError as exc:
            raise VaultError("could not write vault atomically") from exc
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def normalize_scopes(scopes: Sequence[str]) -> tuple[str, ...]:
    if isinstance(scopes, (str, bytes)) or not isinstance(scopes, Sequence):
        raise ValueError("scopes must be a sequence of strings")
    if len(scopes) > 32:
        raise ValueError("too many scopes (maximum 32)")
    cleaned: set[str] = set()
    for scope in scopes:
        if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope):
            raise ValueError(f"invalid scope: {scope!r}")
        cleaned.add(scope)
    if not cleaned:
        raise ValueError("at least one scope is required")
    return tuple(sorted(cleaned))


def _validate_ttl(ttl_seconds: int) -> int:
    if (
        not isinstance(ttl_seconds, int)
        or isinstance(ttl_seconds, bool)
        or ttl_seconds < MIN_TTL_SECONDS
        or ttl_seconds > MAX_TTL_SECONDS
    ):
        raise ValueError(
            f"ttl_seconds must be an integer between {MIN_TTL_SECONDS} "
            f"and {MAX_TTL_SECONDS}"
        )
    return ttl_seconds


# Server-supplied text is echoed into error messages: strip control
# characters (including terminal escape sequences) before echoing anything.
_SERVER_TEXT_CONTROLS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _sanitize_server_text(value: str, limit: int) -> str:
    return _SERVER_TEXT_CONTROLS_RE.sub("", value)[:limit]


def _validate_nonce(nonce: str) -> str:
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise ValueError("challenge nonce must be 16-512 URL-safe/hex characters")
    return nonce


def _validate_fingerprint(fingerprint: str) -> str:
    if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.fullmatch(fingerprint):
        raise ValueError("fingerprint must be 64 lower-case hex characters")
    return fingerprint


def _validate_base_url(base_url: str) -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url is required")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in base_url):
        raise ValueError("base_url must not contain control characters")
    if any(ch.isspace() for ch in base_url):
        raise ValueError("base_url must not contain whitespace")
    if "\\" in base_url:
        raise ValueError("base_url must not contain backslashes")
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme not in {"https", "http"}:
        raise ValueError("base_url must use https (http is allowed only for loopback)")
    if not parsed.hostname:
        raise ValueError("base_url must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError("credentials must not be embedded in base_url")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not include a query string or fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("base_url has an invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("base_url has an invalid port")
    path = urllib.parse.unquote(parsed.path)
    if any(segment == ".." for segment in path.split("/")):
        raise ValueError("base_url must not contain path traversal segments")
    if parsed.scheme == "http":
        try:
            loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = parsed.hostname.lower() == "localhost"
        if not loopback:
            raise ValueError("plaintext http is allowed only for loopback hosts")
    return base_url.rstrip("/")


# ---------------------------------------------------------------------------
# HTTP connector
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DeviceClient:
    """Thin HTTP connector implementing the Maze device contract."""

    def __init__(
        self,
        base_url: str,
        vault: Vault,
        *,
        timeout: float = HTTP_TIMEOUT_SECONDS,
        opener: urllib.request.OpenerDirector | None = None,
        backend: CryptoBackend | None = None,
    ):
        self.base_url = _validate_base_url(base_url)
        self.vault = vault
        self.timeout = timeout
        self._backend = backend
        if opener is None:
            self._opener = urllib.request.build_opener(_NoRedirectHandler())
        else:
            self._opener = opener

    def _identity(self) -> ClientIdentity:
        return self.vault.load_identity()

    def _require_owner(self, identity: ClientIdentity) -> None:
        if identity.role != "owner":
            raise PermissionError("this operation requires an owner identity")

    def _sign(self, identity: ClientIdentity, payload: Mapping[str, Any]) -> str:
        try:
            backend = self._backend if self._backend is not None else CryptoCoreBackend()
            signature = backend.sign_ml_dsa_65(
                identity.dsa_private_key, canonical_json(payload)
            )
        except CryptoUnavailable:
            raise
        except Exception as exc:  # backend failures must fail closed
            raise CryptoUnavailable("ML-DSA-65 signing failed") from exc
        if not isinstance(signature, (bytes, bytearray)) or not signature:
            raise CryptoUnavailable("crypto backend returned an invalid signature")
        return _b64e(signature)

    def _request(
        self,
        path: str,
        body: Mapping[str, Any],
        *,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = canonical_json(body)
        request = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"maze-client/{VERSION}",
            },
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status = getattr(response, "status", response.getcode())
                if not 200 <= status < 300:
                    raise ApiError(status, "unexpected HTTP status")
                raw = response.read(max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            self._raise_api_error(exc)
            raise AssertionError("unreachable") from exc
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, ValueError):
                raise NetworkError(f"request blocked: {reason}") from exc
            raise NetworkError(f"request failed: {reason}") from exc
        except TimeoutError as exc:
            raise NetworkError("request timed out") from exc
        except OSError as exc:
            raise NetworkError(f"request failed: {exc}") from exc
        if len(raw) > max_response_bytes:
            raise ProtocolError("server response exceeded size limit")
        if not raw:
            raise ProtocolError("server returned an empty response")
        try:
            parsed = _load_json_strict(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ProtocolError("server response is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise ProtocolError("server response must be a JSON object")
        return parsed

    @staticmethod
    def _raise_api_error(exc: urllib.error.HTTPError) -> None:
        message = ""
        code: str | None = None
        try:
            try:
                raw = exc.read(65536)
                payload = _load_json_strict(raw)
                if isinstance(payload, dict):
                    detail = payload.get("error", payload.get("detail", payload.get("message")))
                    if isinstance(detail, str):
                        message = _sanitize_server_text(detail, 512)
                    elif isinstance(detail, dict):
                        msg = detail.get("message")
                        if isinstance(msg, str):
                            message = _sanitize_server_text(msg, 512)
                        c = detail.get("code")
                        if isinstance(c, str):
                            code = _sanitize_server_text(c, 64)
                    c = payload.get("code")
                    if isinstance(c, str):
                        code = _sanitize_server_text(c, 64)
            except Exception:
                message = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass
        raise ApiError(exc.code, message, code) from exc

    def register(self) -> dict[str, Any]:
        identity = self._identity()
        fingerprint = compute_hardware_fingerprint()
        if not hmac.compare_digest(fingerprint, identity.fingerprint):
            raise MazeClientError(
                "hardware fingerprint changed; refusing to register this vault"
            )
        response = self._request(
            "/device/register",
            {
                "device_id": identity.device_id,
                "hardware_fingerprint": identity.fingerprint,
                "public_key": _b64e(identity.dsa_public_key),
            },
        )
        status = response.get("status")
        if status != "pending":
            raise ProtocolError(f"registration expected status 'pending', got {status!r}")
        return response

    def approve_device(
        self,
        *,
        challenge: str,
        target_fingerprint: str,
        role: str,
        scopes: Sequence[str],
        ttl_seconds: int,
    ) -> dict[str, Any]:
        identity = self._identity()
        self._require_owner(identity)
        challenge = _validate_nonce(challenge)
        target_fingerprint = _validate_fingerprint(target_fingerprint)
        if role not in {"owner", "delegated"}:
            raise ValueError("role must be 'owner' or 'delegated'")
        normalized_scopes = normalize_scopes(scopes)
        ttl_seconds = _validate_ttl(ttl_seconds)
        signed = {
            "type": "maze-device-approval-v1",
            "owner_device_id": identity.device_id,
            "challenge": challenge,
            "target_fingerprint": target_fingerprint,
            "role": role,
            "scopes": list(normalized_scopes),
            "ttl_seconds": ttl_seconds,
        }
        signature = self._sign(identity, signed)
        response = self._request(
            "/device/approve",
            {
                **{k: v for k, v in signed.items() if k != "type"},
                "signature": signature,
            },
        )
        status = response.get("status")
        if status not in {"approved", "ok"}:
            raise ProtocolError(f"approval expected status 'approved', got {status!r}")
        return response

    def mint_key(
        self,
        *,
        scopes: Sequence[str],
        ttl_seconds: int,
        target_fingerprint: str | None = None,
    ) -> dict[str, Any]:
        identity = self._identity()
        self._require_owner(identity)
        normalized_scopes = normalize_scopes(scopes)
        ttl_seconds = _validate_ttl(ttl_seconds)
        if target_fingerprint is not None:
            target_fingerprint = _validate_fingerprint(target_fingerprint)
        nonce = secrets.token_urlsafe(32)
        signed = {
            "type": "maze-key-mint-v1",
            "owner_device_id": identity.device_id,
            "nonce": nonce,
            "scopes": list(normalized_scopes),
            "ttl_seconds": ttl_seconds,
        }
        if target_fingerprint is not None:
            signed["target_fingerprint"] = target_fingerprint
        signature = self._sign(identity, signed)
        response = self._request(
            "/device/mint-key",
            {
                **{k: v for k, v in signed.items() if k != "type"},
                "signature": signature,
            },
        )
        access_key = response.get("access_key")
        if not isinstance(access_key, str) or not _ACCESS_KEY_RE.fullmatch(access_key):
            raise ProtocolError("mint-key response is missing a valid access_key")
        return response


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _split_scopes(values: Sequence[str] | None) -> list[str]:
    if not values:
        return []
    scopes: list[str] = []
    for value in values:
        scopes.extend(part.strip() for part in value.split(",") if part.strip())
    return scopes


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="maze_client.py",
        description="Maze device client and owner console",
    )
    parser.add_argument(
        "--vault",
        default=None,
        help=f"vault path (default: {VAULT_ENV} or ~/.maze_client/vault.json)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("fingerprint", help="print the privacy-safe hardware fingerprint")

    init_p = sub.add_parser("init", help="create a new local device identity")
    init_p.add_argument("--role", choices=("owner", "delegated"), default="delegated")
    init_p.add_argument("--scopes", nargs="*", default=None, help="comma-separated scopes")
    init_p.add_argument("--overwrite", action="store_true", help="replace existing vault")

    sub.add_parser("show", help="show public identity metadata")

    reg_p = sub.add_parser("register", help="register this device with the server")
    reg_p.add_argument("--url", required=True, help="Maze server base URL")

    approve_p = sub.add_parser("approve", help="approve a pending device (owner only)")
    approve_p.add_argument("--url", required=True)
    approve_p.add_argument("--challenge", required=True, help="server challenge nonce")
    approve_p.add_argument("--target-fingerprint", required=True)
    approve_p.add_argument("--role", choices=("owner", "delegated"), default="delegated")
    approve_p.add_argument("--scopes", nargs="+", required=True)
    approve_p.add_argument("--ttl", type=int, required=True, help="TTL in seconds")

    mint_p = sub.add_parser("mint-key", help="mint an access key (owner only)")
    mint_p.add_argument("--url", required=True)
    mint_p.add_argument("--scopes", nargs="+", required=True)
    mint_p.add_argument("--ttl", type=int, required=True, help="TTL in seconds")
    mint_p.add_argument("--target-fingerprint", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "fingerprint":
            result: Mapping[str, Any] = {
                "hardware_fingerprint": compute_hardware_fingerprint()
            }
        elif args.command == "init":
            scopes = _split_scopes(args.scopes) or ["device:connect"]
            vault = Vault(args.vault)
            fingerprint = compute_hardware_fingerprint()
            identity = ClientIdentity.new(
                fingerprint=fingerprint,
                role=args.role,
                scopes=scopes,
                backend=CryptoCoreBackend(),
            )
            vault.create(identity, overwrite=args.overwrite)
            result = {
                "device_id": identity.device_id,
                "hardware_fingerprint": identity.fingerprint,
                "role": identity.role,
                "scopes": list(identity.scopes),
                "public_key": _b64e(identity.dsa_public_key),
                "vault": str(vault.path),
            }
        elif args.command == "show":
            identity = Vault(args.vault).load_identity()
            result = {
                "device_id": identity.device_id,
                "hardware_fingerprint": identity.fingerprint,
                "role": identity.role,
                "scopes": list(identity.scopes),
                "public_key": _b64e(identity.dsa_public_key),
                "kem_public_key": _b64e(identity.kem_public_key),
                "created_at": identity.created_at,
            }
        elif args.command == "register":
            client = DeviceClient(args.url, Vault(args.vault))
            result = client.register()
        elif args.command == "approve":
            client = DeviceClient(args.url, Vault(args.vault))
            result = client.approve_device(
                challenge=args.challenge,
                target_fingerprint=args.target_fingerprint,
                role=args.role,
                scopes=args.scopes,
                ttl_seconds=args.ttl,
            )
        elif args.command == "mint-key":
            client = DeviceClient(args.url, Vault(args.vault))
            result = client.mint_key(
                scopes=args.scopes,
                ttl_seconds=args.ttl,
                target_fingerprint=args.target_fingerprint,
            )
        else:
            raise AssertionError(f"unhandled command {args.command}")
    except MazeClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (ValueError, PermissionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
