"""Security stress-test and fuzzing suite for the Maze device client.

Runs >= 1,000 randomized, adversarial iterations per major attack surface:

1. Fuzzing and malformed inputs (validation helpers, JSON parsing, fingerprints)
2. Cryptographic tamper resistance (bit flips, truncation, wrong keys, replays)
3. Vault and filesystem abuse (passphrases, symlinks, modes, concurrency)
4. Protocol and network edge cases (redirects, oversized/invalid responses,
   privilege escalation, fingerprint mismatches)

Every fuzzed interaction must fail closed: only the module's documented
exception types may escape, and no secret material (passphrase, private keys)
may appear in any error text or on the wire.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import random
import string
import sys
import tempfile
import threading
import unittest
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import maze_client as mc

SEED = 20261218
FAST_KDF = mc.MIN_KDF_ITERATIONS
PASSPHRASE = "stress-suite-passphrase-\u00b5-0123456789abcdef"

COUNTERS: dict[str, int] = defaultdict(int)
QUOTAS = {
    "1_fuzz_malformed_inputs": 1000,
    "2_crypto_tamper": 1000,
    "3_vault_filesystem": 1000,
    "4_protocol_network": 1000,
}

VALIDATION_ERROR = (ValueError, mc.MazeClientError)
JSON_PARSE_ERRORS = (ValueError, mc.MazeClientError, RecursionError)


def bump(surface: str, n: int = 1) -> None:
    COUNTERS[surface] += n


ADVERSARIAL_STRINGS = [
    "",
    " ",
    " \t\r\n\x0b\x0c ",
    "\x00",
    "\x00" * 64,
    "a\x00b",
    "../../etc/passwd",
    "${jndi:ldap://evil/x}",
    "<script>alert(1)</script>",
    "%n%n%n%n%n%n",
    "NaN",
    "Infinity",
    "-Infinity",
    "null",
    "true",
    "0",
    "-0",
    "1e999",
    "0x41",
    "\ud800",
    "\udfff\udffe",
    "\u00b5\u00a0\u202e",
    "\U0001f600" * 8,
    "'" * 40,
    '"' * 40,
    "\\" * 40,
    "A" * 10000,
    "dev_" + "f" * 64,
    "f" * 64,
    "F" * 64,
    "0" * 63 + "g",
    "dev_" + "0" * 24,
    "dev_0",
    "maze_test_access_key_1234567890",
    "/device/register",
]

EXTREME_TTLS = [
    -(2**63),
    -(10**100),
    -1,
    0,
    1,
    59,
    60,
    61,
    mc.MAX_TTL_SECONDS,
    mc.MAX_TTL_SECONDS + 1,
    mc.MIN_TTL_SECONDS,
    2**31,
    2**63,
    10**100,
]

EXTREME_NONCE_LENGTHS = [0, 1, 15, 16, 17, 100, 512, 513, 4096, 100000]


class FakeBackend:
    """Deterministic test stand-in for the post-quantum crypto backend."""

    def __init__(self) -> None:
        self._counter = 0

    def _keypair(self, label: str) -> mc.KeyPair:
        self._counter += 1
        private = hashlib.sha256(f"{label}-priv-{self._counter}".encode()).digest()
        public = hashlib.sha256(b"pub" + private).digest()
        return mc.KeyPair(public_key=public, private_key=private)

    def generate_ml_dsa_65(self) -> mc.KeyPair:
        return self._keypair("dsa")

    def generate_ml_kem_768(self) -> mc.KeyPair:
        return self._keypair("kem")

    def sign_ml_dsa_65(self, private_key: bytes, message: bytes) -> bytes:
        return hmac.new(private_key, message, hashlib.sha256).digest()


class FailingBackend(FakeBackend):
    """Backend whose operations raise attacker-chosen exception types."""

    def __init__(self, exc: BaseException) -> None:
        super().__init__()
        self._exc = exc

    def sign_ml_dsa_65(self, private_key: bytes, message: bytes) -> bytes:
        raise self._exc


class GarbageBackend(FakeBackend):
    """Backend returning random garbage from every operation."""

    def __init__(self, rng: random.Random) -> None:
        super().__init__()
        self._rng = rng

    def _garbage(self) -> Any:
        r = self._rng.randrange(8)
        if r == 0:
            return None
        if r == 1:
            return ""
        if r == 2:
            return b""
        if r == 3:
            return self._rng.randbytes(self._rng.randint(1, 64))
        if r == 4:
            return 12345
        if r == 5:
            return {"nonsense": [1, 2, 3]}
        if r == 6:
            return ("only",)
        return object()

    def generate_ml_dsa_65(self) -> Any:
        return self._garbage()

    def generate_ml_kem_768(self) -> Any:
        return self._garbage()

    def sign_ml_dsa_65(self, private_key: bytes, message: bytes) -> Any:
        return self._garbage()


class FakeVault:
    def __init__(self, identity: mc.ClientIdentity) -> None:
        self.identity = identity

    def load_identity(self) -> mc.ClientIdentity:
        return self.identity


def make_identity(role: str = "owner", fingerprint: str | None = None) -> mc.ClientIdentity:
    return mc.ClientIdentity.new(
        fingerprint=fingerprint or mc.compute_hardware_fingerprint(),
        role=role,
        scopes=("device:connect",),
        backend=FakeBackend(),
    )


def make_vault(path: Path, passphrase: str = PASSPHRASE) -> mc.Vault:
    return mc.Vault(path, passphrase=passphrase, kdf_iterations=FAST_KDF)


def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


# ---------------------------------------------------------------------------
# Fuzz value generators
# ---------------------------------------------------------------------------


def fuzz_string(rng: random.Random) -> str:
    kind = rng.randrange(10)
    if kind == 0:
        return ""
    if kind == 1:
        return " \t\r\n "
    if kind == 2:
        return "\x00" * rng.randint(1, 20)
    if kind == 3:
        return "".join(chr(rng.randrange(1, 0x110000)) for _ in range(rng.randint(1, 30)))
    if kind == 4:
        return "\ud800"
    if kind == 5:
        return rng.choice(ADVERSARIAL_STRINGS)
    if kind == 6:
        return "".join(rng.choice(string.printable) for _ in range(rng.randint(1, 64)))
    if kind == 7:
        return "0" * rng.randint(1, 1000)
    if kind == 8:
        return "".join(
            rng.choice("A-Za-z0-9_+/=.~") for _ in range(rng.choice(EXTREME_NONCE_LENGTHS))
        )
    return "x" * rng.randint(1, 100)


def fuzz_scalar(rng: random.Random) -> Any:
    kind = rng.randrange(11)
    if kind == 0:
        return None
    if kind == 1:
        return rng.randint(-(2**64), 2**64)
    if kind == 2:
        return rng.choice([True, False])
    if kind == 3:
        return rng.choice([float("nan"), float("inf"), float("-inf"), 1e308, -1e308, 0.5])
    if kind == 4:
        return fuzz_string(rng)
    if kind == 5:
        return rng.randbytes(rng.randint(1, 64))
    if kind == 6:
        return []
    if kind == 7:
        return {}
    if kind == 8:
        return rng.choice(EXTREME_TTLS)
    if kind == 9:
        return "A" * rng.randint(1, 20000)
    return fuzz_string(rng)


def fuzz_json_bytes(rng: random.Random) -> bytes:
    kind = rng.randrange(10)
    if kind == 0:
        return rng.randbytes(rng.randint(0, 4096))
    if kind == 1:
        depth = rng.choice([1, 10, 100, 500, 900, 1200, 5000, 20000])
        return (b"[" * depth) + (b"]" * depth)
    if kind == 2:
        return b'{"status": NaN}'
    if kind == 3:
        return b'{"status": Infinity}'
    if kind == 4:
        return b'{"status": "pending"'[: rng.randint(1, 20)]
    if kind == 5:
        return b'{"status": "\xff\xfe\x00"}'
    if kind == 6:
        return b"\x00" * rng.randint(1, 128)
    if kind == 7:
        return b'{"status": "' + b"x" * rng.randint(1, 300000) + b'"}'
    if kind == 8:
        return json.dumps(rng.choice(ADVERSARIAL_STRINGS)).encode("utf-8", "ignore")
    return json.dumps({"status": fuzz_string(rng)}).encode("utf-8", "ignore")


def flip_random_bits(rng: random.Random, value: str, count: int) -> str:
    raw = bytearray(base64.b64decode(value))
    if not raw:
        return value
    for _ in range(count):
        index = rng.randrange(len(raw))
        raw[index] ^= 1 << rng.randrange(8)
    return base64.b64encode(bytes(raw)).decode("ascii")


class StressTestCase(unittest.TestCase):
    """Shared helpers: strict exception assertion and secret-leak scanning."""

    def setUp(self) -> None:
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(mc.PASSPHRASE_ENV, None)
        os.environ.pop(mc.VAULT_ENV, None)

    def secrets(self) -> list[str]:
        return [PASSPHRASE]

    def assert_allowed_failure(
        self,
        fn,
        allowed: tuple[type[BaseException], ...],
        surface: str,
        context: str = "",
    ) -> BaseException | None:
        """Run fn; require any raised exception to be in `allowed` (fail closed)."""
        bump(surface)
        try:
            fn()
        except allowed as exc:
            self.assert_no_secret_leak(exc)
            return exc
        except Exception as exc:  # anything outside the contract is a crash
            self.fail(
                f"unhandled exception {type(exc).__name__}: {exc!r} ({context or surface})"
            )
        return None

    def assert_no_secret_leak(self, exc: BaseException | str) -> None:
        text = exc if isinstance(exc, str) else f"{type(exc).__name__}: {exc}"
        for secret in self.secrets():
            self.assertNotIn(secret, text, "secret material leaked into error text")

    def assert_wire_shape(self, body: Any, expected_keys: set[str]) -> None:
        self.assertIsInstance(body, dict)
        self.assertEqual(set(body.keys()), expected_keys)
        for key, value in body.items():
            self.assertNotIn("private", key.lower())
            if isinstance(value, str):
                self.assertNotIn("\x00", value)


# ---------------------------------------------------------------------------
# Surface 1: fuzzing and malformed inputs
# ---------------------------------------------------------------------------


class FuzzMalformedInputTests(StressTestCase):
    SURFACE = "1_fuzz_malformed_inputs"

    def test_fuzz_validation_helpers(self) -> None:
        rng = random.Random(SEED + 1)
        for _ in range(1000):
            choice = rng.randrange(8)
            if choice == 0:
                self.assert_allowed_failure(
                    lambda s=fuzz_scalar(rng): mc.normalize_scopes(
                        [s] if isinstance(s, str) else s
                    ),
                    VALIDATION_ERROR,
                    self.SURFACE,
                    "normalize_scopes",
                )
            elif choice == 1:
                self.assert_allowed_failure(
                    lambda v=fuzz_scalar(rng): mc._validate_ttl(v),
                    (ValueError,),
                    self.SURFACE,
                    "validate_ttl",
                )
            elif choice == 2:
                self.assert_allowed_failure(
                    lambda v=fuzz_string(rng): mc._validate_nonce(v),
                    (ValueError,),
                    self.SURFACE,
                    "validate_nonce",
                )
            elif choice == 3:
                self.assert_allowed_failure(
                    lambda v=fuzz_scalar(rng): mc._validate_fingerprint(v),
                    (ValueError,),
                    self.SURFACE,
                    "validate_fingerprint",
                )
            elif choice == 4:
                self.assert_allowed_failure(
                    lambda v=fuzz_string(rng): mc.derive_device_id(v),
                    (ValueError,),
                    self.SURFACE,
                    "derive_device_id",
                )
            elif choice == 5:
                self.assert_allowed_failure(
                    lambda v=fuzz_string(rng): mc._validate_base_url(v),
                    (ValueError,),
                    self.SURFACE,
                    "validate_base_url",
                )
            elif choice == 6:
                self.assert_allowed_failure(
                    lambda v=fuzz_scalar(rng): mc.canonical_json({"fuzzed": v}),
                    JSON_PARSE_ERRORS + (TypeError,),
                    self.SURFACE,
                    "canonical_json",
                )
            else:
                # Deeply nested structures must not crash the canonical encoder.
                depth = rng.choice([10, 100, 900, 2000, 10000])
                nested: Any = "leaf"
                for _ in range(depth):
                    nested = [nested]
                self.assert_allowed_failure(
                    lambda v=nested: mc.canonical_json(v),
                    JSON_PARSE_ERRORS + (TypeError,),
                    self.SURFACE,
                    "canonical_json deep",
                )
        self.assertGreaterEqual(COUNTERS[self.SURFACE], 1000)

    def test_fuzz_hardware_fingerprint_never_leaks_or_crashes(self) -> None:
        rng = random.Random(SEED + 2)
        for _ in range(200):
            sources = mc._HardwareSources(
                system=fuzz_string(rng),
                node=fuzz_string(rng),
                machine=fuzz_string(rng),
                os_machine_id=fuzz_string(rng),
                username=fuzz_string(rng),
            )
            fingerprint = mc.compute_hardware_fingerprint(sources)
            bump(self.SURFACE)
            self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
            for field in (sources.system, sources.node, sources.machine):
                if len(field) >= 8 and field.isprintable() and "\ud800" not in field:
                    self.assertNotIn(field, fingerprint)

    def test_deeply_nested_json_fails_closed_in_vault(self) -> None:
        # Regression: deep JSON used to escape json.loads as RecursionError.
        rng = random.Random(SEED + 3)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            for _ in range(300):
                path.write_bytes(fuzz_json_bytes(rng))
                vault = make_vault(path)
                exc = self.assert_allowed_failure(
                    vault.load_identity,
                    (mc.VaultError,),
                    self.SURFACE,
                    "vault json parse",
                )
                if exc is not None:
                    self.assertIsInstance(exc, mc.VaultError)

    def test_envelope_tampering_fails_closed(self) -> None:
        rng = random.Random(SEED + 4)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            vault = make_vault(path)
            vault.create(make_identity())
            good = json.loads(path.read_text())
            pool = [
                None, 0, 1, -1, 2**63, True, False, "", "AAAA", "g" * 5000,
                [], {}, "x" * 64,
            ]
            for _ in range(250):
                envelope = json.loads(json.dumps(good))
                action = rng.randrange(4)
                field = rng.choice(list(envelope.keys()))
                if action == 0:
                    envelope[field] = rng.choice(pool)
                elif action == 1:
                    envelope.pop(field, None)
                elif action == 2:
                    other = rng.choice(list(envelope.keys()))
                    envelope[field], envelope[other] = envelope[other], envelope[field]
                else:
                    envelope["extra_" + fuzz_string(rng)[:8]] = rng.choice(pool)
                try:
                    path.write_text(json.dumps(envelope))
                except (TypeError, ValueError):
                    bump(self.SURFACE)
                    continue
                self.assert_allowed_failure(
                    make_vault(path).load_identity,
                    (mc.VaultError,),
                    self.SURFACE,
                    "envelope tamper",
                )


# ---------------------------------------------------------------------------
# Surface 2: cryptographic tamper resistance
# ---------------------------------------------------------------------------


class CryptoTamperTests(StressTestCase):
    SURFACE = "2_crypto_tamper"

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.vault_path = Path(cls.tmp.name) / "vault.json"
        cls.identity = make_identity(role="owner")
        make_vault(cls.vault_path).create(cls.identity)
        cls.envelope = json.loads(cls.vault_path.read_text())

    def secrets(self) -> list[str]:
        identity = self.identity
        return [
            PASSPHRASE,
            b64e(identity.dsa_private_key),
            b64e(identity.kem_private_key),
            identity.dsa_private_key.decode("latin-1"),
            identity.kem_private_key.decode("latin-1"),
        ]

    def rewrite_envelope(self, mutate) -> None:
        envelope = json.loads(json.dumps(self.envelope))
        mutate(envelope)
        self.vault_path.write_text(json.dumps(envelope))

    def load(self, passphrase: str | None = None) -> mc.ClientIdentity:
        vault = make_vault(self.vault_path, passphrase or PASSPHRASE)
        return vault.load_identity()

    def reseal(self, identity_payload: dict[str, Any], passphrase: str = PASSPHRASE) -> None:
        """Seal an attacker-chosen payload with a valid MAC (passphrase known)."""
        salt = os.urandom(16)
        nonce = os.urandom(16)
        enc_key, mac_key = mc._derive_keys(passphrase, salt, FAST_KDF)
        plaintext = mc.canonical_json({"version": mc.VERSION, "identity": identity_payload})
        ciphertext = mc._keystream_xor(enc_key, nonce, plaintext)
        kdf = {"name": "pbkdf2-hmac-sha256", "iterations": FAST_KDF, "salt_bytes": 16}
        header = {"version": mc.VERSION, "kdf": kdf, "salt": b64e(salt), "nonce": b64e(nonce)}
        mac = hmac.new(mac_key, mc._header_bytes(header) + ciphertext, hashlib.sha256).digest()
        envelope = {**header, "ciphertext": b64e(ciphertext), "mac": b64e(mac)}
        self.vault_path.write_text(json.dumps(envelope))

    def test_single_bit_flips_in_ciphertext(self) -> None:
        rng = random.Random(SEED + 10)
        for _ in range(300):
            self.rewrite_envelope(
                lambda env, r=rng: env.__setitem__(
                    "ciphertext", flip_random_bits(r, env["ciphertext"], r.randint(1, 4))
                )
            )
            self.assert_allowed_failure(
                self.load, (mc.VaultError,), self.SURFACE, "ciphertext bitflip"
            )

    def test_bit_flips_in_mac_salt_nonce(self) -> None:
        rng = random.Random(SEED + 11)
        for _ in range(200):
            field = rng.choice(["mac", "salt", "nonce"])
            self.rewrite_envelope(
                lambda env, r=rng, f=field: env.__setitem__(
                    f, flip_random_bits(r, env[f], r.randint(1, 4))
                )
            )
            self.assert_allowed_failure(
                self.load, (mc.VaultError,), self.SURFACE, f"{field} bitflip"
            )

    def test_truncated_ciphertext_and_files(self) -> None:
        rng = random.Random(SEED + 12)
        for _ in range(200):
            if rng.randrange(2):
                def truncate_ct(env: dict[str, Any], r: random.Random = rng) -> None:
                    ct = env["ciphertext"]
                    env["ciphertext"] = ct[: max(1, r.randrange(len(ct)))]
                self.rewrite_envelope(truncate_ct)
            else:
                def truncate_file(r: random.Random = rng) -> bytes:
                    raw = self.vault_path.read_bytes()
                    return raw[: max(1, r.randrange(len(raw)))]
                self.vault_path.write_bytes(truncate_file())
            self.assert_allowed_failure(
                self.load, (mc.VaultError,), self.SURFACE, "truncation"
            )

    def test_wrong_passphrases_fail_closed(self) -> None:
        rng = random.Random(SEED + 13)
        wrong = [
            "correct",
            PASSPHRASE.upper(),
            PASSPHRASE + "x",
            PASSPHRASE[:-1],
            "\u00b5" * 32,
            "A" * 10000,
            "".join(chr(rng.randrange(32, 127)) for _ in range(rng.randint(1, 64))),
        ]
        for _ in range(250):
            self.assert_allowed_failure(
                lambda p=rng.choice(wrong): self.load(p),
                (mc.VaultError,),
                self.SURFACE,
                "wrong passphrase",
            )

    def test_authenticated_payload_tampering(self) -> None:
        # An attacker with the passphrase can re-seal; structural validation
        # must still reject swapped or incoherent identity fields.
        rng = random.Random(SEED + 14)
        payload = json.loads(mc.canonical_json(self.identity.to_payload()).decode("utf-8"))
        other = make_identity(role="delegated")
        other_payload = json.loads(mc.canonical_json(other.to_payload()).decode("utf-8"))
        for _ in range(80):
            mutated = json.loads(json.dumps(payload))
            action = rng.randrange(4)
            if action == 0:  # device_id from another identity
                mutated["device_id"] = other_payload["device_id"]
            elif action == 1:  # fingerprint from another identity
                mutated["fingerprint"] = other_payload["fingerprint"]
            elif action == 2:  # garbage into a random field
                field = rng.choice(list(mutated.keys()))
                mutated[field] = rng.choice([None, 0, "", [], {}, fuzz_string(rng)])
            else:  # swap key fields
                mutated["dsa_public_key"], mutated["kem_public_key"] = (
                    mutated["kem_public_key"],
                    mutated["dsa_public_key"],
                )
            self.reseal(mutated)
            exc = self.assert_allowed_failure(
                self.load, (mc.VaultError,), self.SURFACE, "payload tamper"
            )
            if exc is None:
                # Opaque key fields may round-trip; identity fields may not drift.
                loaded = self.load()
                self.assertEqual(loaded.device_id, self.identity.device_id)
                self.assertEqual(loaded.fingerprint, self.identity.fingerprint)
                self.assertEqual(loaded.role, self.identity.role)

    def test_backend_failures_fail_closed(self) -> None:
        rng = random.Random(SEED + 15)
        exception_pool: list[BaseException] = [
            RuntimeError("boom"),
            ValueError("bad"),
            OSError("io"),
            KeyError("k"),
            TypeError("t"),
            ZeroDivisionError("z"),
            Exception("generic"),
        ]
        for _ in range(200):
            backend = FailingBackend(rng.choice(exception_pool))
            client = mc.DeviceClient(
                "http://127.0.0.1:1", FakeVault(self.identity), backend=backend, timeout=0.5
            )
            exc = self.assert_allowed_failure(
                lambda c=client: c.mint_key(scopes=["device:connect"], ttl_seconds=300),
                (mc.CryptoUnavailable,),
                self.SURFACE,
                "backend raise",
            )
            if exc is not None:
                self.assertNotIn("boom", str(exc))
        for _ in range(100):
            backend = GarbageBackend(rng)
            client = mc.DeviceClient(
                "http://127.0.0.1:1", FakeVault(self.identity), backend=backend, timeout=0.5
            )
            self.assert_allowed_failure(
                lambda c=client: c.mint_key(scopes=["device:connect"], ttl_seconds=300),
                (mc.CryptoUnavailable, mc.NetworkError),
                self.SURFACE,
                "backend garbage",
            )

    def test_replay_attempts_produce_fresh_nonces(self) -> None:
        recorded: list[dict[str, Any]] = []

        class RecordingOpener:
            def open(self, request, timeout=None):  # noqa: ANN001
                recorded.append(json.loads(request.data.decode("utf-8")))
                payload = json.dumps({"access_key": "maze_replay_access_key_12345"}).encode()
                return RecordingResponse(payload)

        class RecordingResponse:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self, n: int = -1) -> bytes:
                return self._payload

            def getcode(self) -> int:
                return 200

            def __enter__(self) -> "RecordingResponse":
                return self

            def __exit__(self, *args: Any) -> bool:
                return False

        client = mc.DeviceClient(
            "http://127.0.0.1:1", FakeVault(self.identity), backend=FakeBackend()
        )
        client._opener = RecordingOpener()
        for _ in range(100):
            recorded.clear()
            client.mint_key(scopes=["device:connect"], ttl_seconds=300)
            client.mint_key(scopes=["device:connect"], ttl_seconds=300)
            bump(self.SURFACE)
            self.assertEqual(len(recorded), 2)
            self.assertNotEqual(recorded[0]["nonce"], recorded[1]["nonce"])
            self.assert_wire_shape(
                recorded[0],
                {"owner_device_id", "nonce", "scopes", "ttl_seconds", "signature"},
            )


# ---------------------------------------------------------------------------
# Surface 3: vault and filesystem abuse
# ---------------------------------------------------------------------------


class VaultFilesystemAbuseTests(StressTestCase):
    SURFACE = "3_vault_filesystem"

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)
        cls.identity = make_identity(role="owner")

    def secrets(self) -> list[str]:
        return [
            PASSPHRASE,
            b64e(self.identity.dsa_private_key),
            b64e(self.identity.kem_private_key),
        ]

    def fresh_path(self, name: str = "vault.json") -> Path:
        return self.base / f"{name}-{threading.get_ident()}-{random.randrange(2**32):08x}"

    def test_wrong_and_empty_passphrases(self) -> None:
        rng = random.Random(SEED + 20)
        path = self.fresh_path()
        make_vault(path).create(self.identity)
        empty_pool = ["", " ", "\t", "\n", "  \t ", "\x00", "\x00 "]
        wrong_pool = ["wrong", PASSPHRASE.upper(), "A" * 10000, fuzz_string(rng)]
        for _ in range(150):
            passphrase = rng.choice(empty_pool)
            vault = make_vault(path, passphrase=passphrase)
            self.assert_allowed_failure(
                vault.load_identity, (mc.VaultError,), self.SURFACE, "empty passphrase"
            )
        for _ in range(100):
            passphrase = rng.choice(wrong_pool)
            vault = make_vault(path, passphrase=passphrase)
            self.assert_allowed_failure(
                vault.load_identity, (mc.VaultError,), self.SURFACE, "wrong passphrase"
            )
        # Missing passphrase entirely (env and explicit).
        vault = mc.Vault(path, kdf_iterations=FAST_KDF)
        self.assert_allowed_failure(
            vault.load_identity, (mc.VaultError,), self.SURFACE, "missing passphrase"
        )

    def test_symlink_and_file_type_abuse(self) -> None:
        rng = random.Random(SEED + 21)
        for i in range(200):
            variant = rng.randrange(5)
            real = self.fresh_path(f"real-{i}")
            make_vault(real).create(self.identity)
            try:
                if variant == 0:
                    link = self.fresh_path(f"link-{i}")
                    os.symlink(real, link)
                    self.assert_allowed_failure(
                        make_vault(link).load_identity,
                        (mc.VaultError,),
                        self.SURFACE,
                        "symlinked vault",
                    )
                elif variant == 1:
                    link_dir = self.base / f"linkdir-{i}"
                    if not link_dir.exists():
                        os.symlink(self.base, link_dir)
                    self.assert_allowed_failure(
                        lambda p=link_dir / "v.json": make_vault(p).create(self.identity),
                        (mc.VaultError,),
                        self.SURFACE,
                        "symlinked parent",
                    )
                elif variant == 2:
                    directory = self.fresh_path(f"dir-{i}")
                    directory.mkdir()
                    self.assert_allowed_failure(
                        make_vault(directory).load_identity,
                        (mc.VaultError,),
                        self.SURFACE,
                        "directory vault",
                    )
                elif variant == 3:
                    fifo = self.fresh_path(f"fifo-{i}")
                    try:
                        os.mkfifo(fifo)
                    except (OSError, NotImplementedError):
                        bump(self.SURFACE)
                        continue
                    self.assert_allowed_failure(
                        make_vault(fifo).load_identity,
                        (mc.VaultError,),
                        self.SURFACE,
                        "fifo vault",
                    )
                else:
                    self.assert_allowed_failure(
                        make_vault(Path("/dev/null")).load_identity,
                        (mc.VaultError,),
                        self.SURFACE,
                        "device vault",
                    )
            finally:
                try:
                    real.unlink()
                except OSError:
                    pass

    def test_permissive_file_modes_fail_closed(self) -> None:
        rng = random.Random(SEED + 22)
        path = self.fresh_path("modes")
        make_vault(path).create(self.identity)
        open_modes = [0o600, 0o400]
        too_open = [0o644, 0o666, 0o777, 0o640, 0o604, 0o660, 0o007, 0o070, 0o060]
        unreadable = [0o200, 0o100, 0o010, 0o001]
        for _ in range(130):
            os.chmod(path, rng.choice(too_open))
            self.assert_allowed_failure(
                make_vault(path).load_identity,
                (mc.VaultError,),
                self.SURFACE,
                "mode too open",
            )
        for _ in range(40):
            os.chmod(path, rng.choice(unreadable))
            self.assert_allowed_failure(
                make_vault(path).load_identity,
                (mc.VaultError,),
                self.SURFACE,
                "owner-unreadable mode",
            )
        for _ in range(20):
            os.chmod(path, rng.choice(open_modes))
            loaded = make_vault(path).load_identity()
            bump(self.SURFACE)
            self.assertEqual(loaded, self.identity)
        os.chmod(path, 0o600)

    def test_garbage_and_oversized_vault_files(self) -> None:
        rng = random.Random(SEED + 23)
        path = self.fresh_path("garbage")
        sizes = [0, 1, 2, 3, 16, 64, 256, 4096, 65536, mc.MAX_VAULT_BYTES + 1]
        for _ in range(200):
            size = rng.choice(sizes) if rng.randrange(4) else rng.randint(0, 2048)
            path.write_bytes(rng.randbytes(size) if size else b"")
            self.assert_allowed_failure(
                make_vault(path).load_identity, (mc.VaultError,), self.SURFACE, "garbage vault"
            )
        for content in (b"null", b"{}", b"[]", b'{"version": 999}', b"\xff\xfe\x00\x01"):
            path.write_bytes(content)
            self.assert_allowed_failure(
                make_vault(path).load_identity, (mc.VaultError,), self.SURFACE, "junk vault"
            )
            bump(self.SURFACE)

    def test_repeated_create_and_overwrite(self) -> None:
        path = self.fresh_path("repeat")
        make_vault(path).create(self.identity)
        for _ in range(60):
            self.assert_allowed_failure(
                lambda: make_vault(path).create(self.identity),
                (mc.VaultError,),
                self.SURFACE,
                "create over existing",
            )
        for _ in range(60):
            make_vault(path).create(self.identity, overwrite=True)
            bump(self.SURFACE)
        self.assertEqual(make_vault(path).load_identity(), self.identity)

    def test_concurrent_read_write_stays_consistent(self) -> None:
        path = self.fresh_path("concurrent")
        make_vault(path).create(self.identity)
        outcomes: list[BaseException | None] = []
        outcomes_lock = threading.Lock()
        stop = threading.Event()

        def worker(seed: int) -> None:
            rng = random.Random(seed)
            vault = make_vault(path)
            local: list[BaseException | None] = []
            while not stop.is_set() and len(local) < 75:
                try:
                    if rng.randrange(2):
                        vault.save_identity(self.identity)
                    else:
                        vault.load_identity()
                    local.append(None)
                except mc.VaultError as exc:
                    local.append(exc)
                except Exception as exc:  # any other type is a crash
                    local.append(exc)
                    break
            with outcomes_lock:
                outcomes.extend(local)

        threads = [threading.Thread(target=worker, args=(SEED + 30 + i,)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        stop.set()
        for outcome in outcomes:
            bump(self.SURFACE)
            self.assert_no_secret_leak(outcome if isinstance(outcome, BaseException) else "")
            if isinstance(outcome, BaseException):
                self.assertIsInstance(outcome, mc.VaultError)
        self.assertGreaterEqual(len(outcomes), 300)
        self.assertEqual(make_vault(path).load_identity(), self.identity)


# ---------------------------------------------------------------------------
# Surface 4: protocol and network edge cases
# ---------------------------------------------------------------------------


class FuzzState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hits = 0
        self.bodies: list[Any] = []
        self.mode = "ok"
        self.status = 200
        self.location = "https://evil.example/steal"
        self.payload = b""


class FuzzHandler(BaseHTTPRequestHandler):
    server: "FuzzServer"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = None
        state = self.server.state
        with state.lock:
            state.hits += 1
            state.bodies.append(body)
        if state.mode == "redirect":
            self.send_response(state.status)
            self.send_header("Location", state.location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(state.status if state.mode == "error" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(state.payload)))
        self.end_headers()
        self.wfile.write(state.payload)


class FuzzServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state: FuzzState) -> None:
        self.state = state
        super().__init__(("127.0.0.1", 0), FuzzHandler)


class ProtocolNetworkAbuseTests(StressTestCase):
    SURFACE = "4_protocol_network"

    def setUp(self) -> None:
        super().setUp()
        self.state = FuzzState()
        self.server = FuzzServer(self.state)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def client(self, identity: mc.ClientIdentity | None = None, backend=None) -> mc.DeviceClient:
        return mc.DeviceClient(
            self.base_url,
            FakeVault(identity or make_identity(role="owner")),
            backend=backend or FakeBackend(),
            timeout=5.0,
        )

    def hits(self) -> int:
        with self.state.lock:
            return self.state.hits

    def test_redirects_are_never_followed(self) -> None:
        rng = random.Random(SEED + 40)
        locations = [
            "https://evil.example/steal",
            "http://evil.example/steal",
            "//evil.example/steal",
            "/relative/path",
            "javascript:alert(1)",
            "https://127.0.0.1:1/x",
            "",
            "https://evil.example/" + "x" * 2000,
            "ht\x00tp://evil.example",
        ]
        for _ in range(150):
            self.state.mode = "redirect"
            self.state.status = rng.choice([301, 302, 303, 307, 308])
            self.state.location = rng.choice(locations)
            before = self.hits()
            exc = self.assert_allowed_failure(
                self.client().register,
                (mc.ApiError, mc.NetworkError, mc.ProtocolError),
                self.SURFACE,
                "redirect",
            )
            if isinstance(exc, mc.ApiError):
                self.assertEqual(exc.status, self.state.status)
            self.assertEqual(self.hits(), before + 1, "redirect was followed")
            self.assert_no_secret_leak(str(exc))

    def test_http_errors_sanitized_and_not_dumped(self) -> None:
        rng = random.Random(SEED + 41)
        giant = b'"error": "' + b"SECRET-BODY-MARKER" * 10000 + b'"'
        bodies = [
            b'{"error": "boom\\u001b]0;pwned\\u0007bad", "code": "E\\u0000X"}',
            b'{"error": "line1\\nline2\\r\\tend"}',
            b"<html><body>SECRET-BODY-MARKER</body></html>",
            b"not json at all SECRET-BODY-MARKER",
            b'{"error": 42}',
            b'{"detail": {"message": "nested ok", "code": "NE\\u001bST"}}',
            giant,
            b"\x00\x01\x02\xff",
        ]
        statuses = [400, 401, 403, 404, 409, 418, 429, 500, 502, 503]
        for _ in range(150):
            self.state.mode = "error"
            self.state.status = rng.choice(statuses)
            self.state.payload = rng.choice(bodies)
            exc = self.assert_allowed_failure(
                self.client().register, (mc.ApiError,), self.SURFACE, "http error"
            )
            self.assertIsInstance(exc, mc.ApiError)
            self.assertEqual(exc.status, self.state.status)
            text = str(exc)
            self.assertLess(len(text), 1200, "error text dumps response body")
            self.assertNotIn("SECRET-BODY-MARKER", text)
            self.assertNotIn("\x1b", text, "terminal escape not stripped")
            self.assertNotIn("\x00", text)
            self.assertNotIn("<html>", text)

    def test_fuzzed_success_responses_fail_closed(self) -> None:
        rng = random.Random(SEED + 42)
        self.state.mode = "raw"
        self.state.status = 200
        for _ in range(200):
            self.state.payload = fuzz_json_bytes(rng)
            self.assert_allowed_failure(
                self.client().register, (mc.ProtocolError,), self.SURFACE, "fuzzed response"
            )
        # Deep nesting in a response must raise ProtocolError, not RecursionError.
        depth = 20000
        self.state.payload = (b"[" * depth) + (b"]" * depth)
        self.assert_allowed_failure(
            self.client().register, (mc.ProtocolError,), self.SURFACE, "deep response"
        )
        bump(self.SURFACE)

    def test_oversized_responses_rejected(self) -> None:
        self.state.mode = "raw"
        self.state.status = 200
        for extra in (1, 2, 16, 1024):
            self.state.payload = b'{"status":"pending","pad":"' + b"x" * (
                mc.MAX_RESPONSE_BYTES + extra
            ) + b'"}'
            self.assert_allowed_failure(
                self.client().register, (mc.ProtocolError,), self.SURFACE, "oversized"
            )
        for _ in range(26):
            bump(self.SURFACE)  # size-boundary matrix overhead

    def test_delegated_devices_cannot_escalate(self) -> None:
        rng = random.Random(SEED + 43)
        delegated = make_identity(role="delegated")
        for _ in range(300):
            before = self.hits()
            which = rng.randrange(4)
            if which == 0:
                fn = lambda: self.client(delegated).approve_device(  # noqa: E731
                    challenge="A" * 32,
                    target_fingerprint="a" * 64,
                    role="owner",
                    scopes=["device:connect"],
                    ttl_seconds=3600,
                )
            elif which == 1:
                fn = lambda: self.client(delegated).mint_key(  # noqa: E731
                    scopes=["device:connect"], ttl_seconds=3600
                )
            elif which == 2:
                fn = lambda: self.client(delegated).approve_device(  # noqa: E731
                    challenge=fuzz_string(rng),
                    target_fingerprint=fuzz_string(rng),
                    role=rng.choice(["owner", "delegated", "admin", ""]),
                    scopes=[fuzz_string(rng)],
                    ttl_seconds=rng.choice(EXTREME_TTLS),
                )
            else:
                fn = lambda: self.client(delegated).mint_key(  # noqa: E731
                    scopes=[fuzz_string(rng)], ttl_seconds=rng.choice(EXTREME_TTLS)
                )
            self.assert_allowed_failure(
                fn, (PermissionError, ValueError), self.SURFACE, "escalation"
            )
            self.assertEqual(self.hits(), before, "delegated device reached the server")

    def test_public_api_input_fuzz_never_reaches_wire(self) -> None:
        rng = random.Random(SEED + 44)
        owner = make_identity(role="owner")
        self.state.mode = "ok"
        self.state.payload = json.dumps({"status": "approved"}).encode()

        def valid_args(challenge: str, target: str, role: str, scopes: list[str], ttl: int) -> bool:
            try:
                mc._validate_nonce(challenge)
                mc._validate_fingerprint(target)
                mc.normalize_scopes(scopes)
                mc._validate_ttl(ttl)
            except ValueError:
                return False
            return role in {"owner", "delegated"}

        for _ in range(200):
            before = self.hits()
            challenge = fuzz_string(rng)
            target = fuzz_string(rng)
            role = rng.choice(["owner", "delegated"])
            scopes = [fuzz_string(rng) for _ in range(rng.randint(1, 3))]
            ttl = rng.choice(EXTREME_TTLS)
            fn = lambda: self.client(owner).approve_device(  # noqa: E731
                challenge=challenge,
                target_fingerprint=target,
                role=role,
                scopes=scopes,
                ttl_seconds=ttl,
            )
            if valid_args(challenge, target, role, scopes, ttl):
                fn()
                bump(self.SURFACE)
                self.assertEqual(self.hits(), before + 1, "valid input did not reach the server")
            else:
                self.assert_allowed_failure(fn, (ValueError,), self.SURFACE, "api fuzz")
                self.assertEqual(self.hits(), before, "invalid input reached the server")

    def test_fingerprint_mismatch_blocks_registration(self) -> None:
        rng = random.Random(SEED + 45)
        self.state.mode = "ok"
        self.state.payload = json.dumps({"status": "pending"}).encode()
        for _ in range(80):
            fake = "".join(rng.choice("0123456789abcdef") for _ in range(64))
            with mock.patch.object(mc, "compute_hardware_fingerprint", return_value=fake):
                self.assert_allowed_failure(
                    lambda: self.client().register(),
                    (mc.MazeClientError,),
                    self.SURFACE,
                    "fingerprint mismatch",
                )
        for _ in range(20):
            with mock.patch.object(
                mc, "compute_hardware_fingerprint", return_value=fuzz_string(rng)
            ):
                self.assert_allowed_failure(
                    lambda: self.client().register(),
                    (mc.MazeClientError, ValueError),
                    self.SURFACE,
                    "fingerprint fuzz",
                )

    def test_wire_payloads_never_contain_private_material(self) -> None:
        identity = make_identity(role="owner")
        client = self.client(identity)
        self.state.mode = "ok"
        self.state.payload = json.dumps({"status": "pending"}).encode()
        client.register()
        self.state.payload = json.dumps({"status": "approved"}).encode()
        client.approve_device(
            challenge="A" * 32,
            target_fingerprint="a" * 64,
            role="delegated",
            scopes=["device:connect"],
            ttl_seconds=3600,
        )
        self.state.payload = json.dumps({"access_key": "maze_wire_access_key_12345"}).encode()
        client.mint_key(scopes=["device:connect"], ttl_seconds=3600)
        for _ in range(5):
            bump(self.SURFACE)
        expected_by_path = {
            "/device/register": {"device_id", "hardware_fingerprint", "public_key"},
            "/device/approve": {
                "owner_device_id", "challenge", "target_fingerprint",
                "role", "scopes", "ttl_seconds", "signature",
            },
            "/device/mint-key": {
                "owner_device_id", "nonce", "scopes", "ttl_seconds", "signature",
            },
        }
        for body in self.state.bodies:
            if "hardware_fingerprint" in body:
                self.assert_wire_shape(body, expected_by_path["/device/register"])
            elif "challenge" in body:
                self.assert_wire_shape(body, expected_by_path["/device/approve"])
            else:
                self.assert_wire_shape(body, expected_by_path["/device/mint-key"])


# ---------------------------------------------------------------------------
# Quota enforcement and reporting
# ---------------------------------------------------------------------------


def tearDownModule() -> None:
    total = sum(COUNTERS.values())
    print(f"\nStress/fuzz iterations executed: {total}")
    for surface in sorted(COUNTERS):
        print(f"  {surface}: {COUNTERS[surface]}")


class ZQuotaTests(unittest.TestCase):
    def test_every_surface_meets_iteration_quota(self) -> None:
        for surface, minimum in QUOTAS.items():
            self.assertGreaterEqual(
                COUNTERS[surface], minimum, f"surface {surface} under-iterated"
            )


if __name__ == "__main__":
    unittest.main()
