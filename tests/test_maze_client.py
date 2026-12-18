from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import maze_client as mc


class FakeBackend:
    """Test-only deterministic stand-in; never used by production defaults."""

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


def make_identity(role: str = "owner", scopes: tuple[str, ...] = ("device:connect",)) -> mc.ClientIdentity:
    return mc.ClientIdentity.new(
        fingerprint=mc.compute_hardware_fingerprint(),
        role=role,
        scopes=scopes,
        backend=FakeBackend(),
    )


class FakeVault:
    def __init__(self, identity: mc.ClientIdentity) -> None:
        self.identity = identity

    def load_identity(self) -> mc.ClientIdentity:
        return self.identity


class ServerState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.responses: dict[str, tuple[int, dict[str, Any]]] = {
            "/device/register": (200, {"status": "pending"}),
            "/device/approve": (200, {"status": "approved"}),
            "/device/mint-key": (
                200,
                {"access_key": "maze_test_access_key_1234567890", "expires_in": 3600},
            ),
        }
        self.redirect = False


class Handler(BaseHTTPRequestHandler):
    server: "TestServer"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
            parse_error = None
        except Exception as exc:
            body = None
            parse_error = str(exc)
        self.server.state.requests.append(
            {
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
                "parse_error": parse_error,
            }
        )
        if self.server.state.redirect:
            self.send_response(302)
            self.send_header("Location", "https://evil.example/steal")
            self.end_headers()
            return
        status, payload = self.server.state.responses.get(
            self.path, (404, {"error": "not found"})
        )
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class TestServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, state: ServerState) -> None:
        self.state = state
        super().__init__(("127.0.0.1", 0), Handler)


class ServerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = ServerState()
        self.server = TestServer(self.state)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def client(self, identity: mc.ClientIdentity | None = None) -> mc.DeviceClient:
        identity = identity or make_identity()
        vault = FakeVault(identity)
        return mc.DeviceClient(self.url, vault, backend=FakeBackend())


class FingerprintTests(unittest.TestCase):
    def test_deterministic_privacy_and_sensitive_to_each_source(self) -> None:
        base = mc._HardwareSources("Linux", "host-a", "x86_64", "machine-id-1", "alice")
        fp = mc.compute_hardware_fingerprint(base)
        self.assertEqual(fp, mc.compute_hardware_fingerprint(base))
        self.assertRegex(fp, r"^[0-9a-f]{64}$")
        for secret in ("host-a", "machine-id-1", "alice"):
            self.assertNotIn(secret, fp)
        changed = mc._HardwareSources("Linux", "host-b", "x86_64", "machine-id-1", "alice")
        self.assertNotEqual(fp, mc.compute_hardware_fingerprint(changed))

    def test_device_id_is_derived_and_validated(self) -> None:
        fp = mc.compute_hardware_fingerprint()
        device_id = mc.derive_device_id(fp)
        self.assertEqual(device_id, mc.derive_device_id(fp))
        self.assertRegex(device_id, r"^dev_[0-9a-f]{24}$")
        with self.assertRaises(ValueError):
            mc.derive_device_id("not-a-fingerprint")


class CryptoAdapterTests(unittest.TestCase):
    def test_missing_crypto_core_fails_closed(self) -> None:
        old = sys.modules.get("crypto_core", ...)
        sys.modules["crypto_core"] = None  # type: ignore[assignment]
        try:
            with self.assertRaises(mc.CryptoUnavailable):
                mc.CryptoCoreBackend()
        finally:
            if old is ...:
                sys.modules.pop("crypto_core", None)
            else:
                sys.modules["crypto_core"] = old  # type: ignore[assignment]

    def test_adapter_resolves_crypto_core_helpers(self) -> None:
        module = ModuleType("crypto_core")
        module.generate_ml_dsa_65_keypair = lambda: {"public_key": b"dpub", "private_key": b"dpriv"}  # type: ignore[attr-defined]
        module.sign_ml_dsa_65 = lambda priv, msg: b"sig:" + priv[:1] + msg[:1]  # type: ignore[attr-defined]
        module.generate_ml_kem_768_keypair = lambda: (b"kpub", b"kpriv")  # type: ignore[attr-defined]
        backend = mc.CryptoCoreBackend(module)
        dsa = backend.generate_ml_dsa_65()
        self.assertEqual((dsa.public_key, dsa.private_key), (b"dpub", b"dpriv"))
        self.assertEqual(backend.sign_ml_dsa_65(b"x", b"m"), b"sig:xm")
        kem = backend.generate_ml_kem_768()
        self.assertEqual((kem.public_key, kem.private_key), (b"kpub", b"kpriv"))

    def test_adapter_rejects_missing_helpers(self) -> None:
        with self.assertRaises(mc.CryptoUnavailable):
            mc.CryptoCoreBackend(ModuleType("crypto_core"))


class VaultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "nested" / "vault.json"
        self.passphrase = "correct horse battery staple"
        self.vault = mc.Vault(self.path, passphrase=self.passphrase, kdf_iterations=100_000)
        self.identity = make_identity(role="owner", scopes=("device:connect", "keys:mint"))

    def test_roundtrip_and_at_rest_protection(self) -> None:
        self.vault.create(self.identity)
        raw = self.path.read_bytes()
        self.assertNotIn(self.identity.dsa_private_key, raw)
        self.assertNotIn(self.passphrase.encode(), raw)
        self.assertNotIn(b"device:connect", raw)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)
        loaded = self.vault.load_identity()
        self.assertEqual(loaded, self.identity)

    def test_missing_passphrase_and_wrong_passphrase_fail_closed(self) -> None:
        self.vault.create(self.identity)
        old = os.environ.pop(mc.PASSPHRASE_ENV, None)
        try:
            with self.assertRaises(mc.VaultError):
                mc.Vault(self.path, kdf_iterations=100_000).load_identity()
        finally:
            if old is not None:
                os.environ[mc.PASSPHRASE_ENV] = old
        wrong = mc.Vault(self.path, passphrase="wrong passphrase", kdf_iterations=100_000)
        with self.assertRaises(mc.VaultError):
            wrong.load_identity()

    def test_env_passphrase_is_supported(self) -> None:
        old = os.environ.get(mc.PASSPHRASE_ENV)
        os.environ[mc.PASSPHRASE_ENV] = self.passphrase
        try:
            env_vault = mc.Vault(self.path, kdf_iterations=100_000)
            env_vault.create(self.identity)
            self.assertEqual(env_vault.load_identity(), self.identity)
        finally:
            if old is None:
                os.environ.pop(mc.PASSPHRASE_ENV, None)
            else:
                os.environ[mc.PASSPHRASE_ENV] = old

    def test_tamper_and_symlink_fail_closed(self) -> None:
        self.vault.create(self.identity)
        envelope = json.loads(self.path.read_text())
        cipher = bytearray(base64.b64decode(envelope["ciphertext"]))
        cipher[0] ^= 1
        envelope["ciphertext"] = base64.b64encode(bytes(cipher)).decode()
        self.path.write_text(json.dumps(envelope))
        with self.assertRaises(mc.VaultError):
            self.vault.load_identity()
        link = Path(self.tmp.name) / "link.json"
        try:
            link.symlink_to(self.path)
        except (OSError, NotImplementedError):
            fake_stat = os.stat_result(
                (stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0)
            )
            with mock.patch.object(Path, "lstat", return_value=fake_stat):
                with self.assertRaises(mc.VaultError):
                    self.vault.load_identity()
        else:
            with self.assertRaises(mc.VaultError):
                mc.Vault(
                    link, passphrase=self.passphrase, kdf_iterations=100_000
                ).load_identity()

    def test_no_silent_overwrite(self) -> None:
        self.vault.create(self.identity)
        with self.assertRaises(mc.VaultError):
            self.vault.create(self.identity)

    def test_rejects_overly_open_permissions(self) -> None:
        with self.assertRaises(mc.VaultError):
            mc._validate_vault_file_mode(stat.S_IFREG | 0o644)
        mc._validate_vault_file_mode(stat.S_IFREG | 0o600)
        self.vault.create(self.identity)
        os.chmod(self.path, 0o644)
        if os.name == "posix":
            with self.assertRaises(mc.VaultError):
                self.vault.load_identity()

    def test_rejects_symlinked_parent_directory(self) -> None:
        real = Path(self.tmp.name) / "real"
        real.mkdir()
        link = Path(self.tmp.name) / "linked"
        try:
            link.symlink_to(real, target_is_directory=True)
        except (OSError, NotImplementedError):
            with mock.patch.object(
                Path, "is_symlink", autospec=True, side_effect=lambda p: p == link
            ):
                vault = mc.Vault(
                    link / "vault.json", passphrase=self.passphrase, kdf_iterations=100_000
                )
                with self.assertRaises(mc.VaultError):
                    vault.create(self.identity)
        else:
            vault = mc.Vault(
                link / "vault.json", passphrase=self.passphrase, kdf_iterations=100_000
            )
            with self.assertRaises(mc.VaultError):
                vault.create(self.identity)
        self.assertFalse((real / "vault.json").exists())

    def test_rejects_non_finite_vault_json(self) -> None:
        self.path.parent.mkdir(parents=True, mode=0o700)
        self.path.write_text('{"version": NaN}')
        os.chmod(self.path, 0o600)
        with self.assertRaises(mc.VaultError):
            self.vault.load_identity()


class ValidationTests(unittest.TestCase):
    def test_scopes(self) -> None:
        self.assertEqual(mc.normalize_scopes(["b:read", "a:write", "b:read"]), ("a:write", "b:read"))
        for bad in ([], ["bad scope"], ["x" * 65], ["*"], "a:b"):
            with self.assertRaises(ValueError):
                mc.normalize_scopes(bad)  # type: ignore[arg-type]

    def test_base_url_rules(self) -> None:
        self.assertEqual(mc._validate_base_url("https://maze.example/"), "https://maze.example")
        self.assertEqual(mc._validate_base_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        for bad in (
            "http://maze.example",
            "ftp://maze.example",
            "https://user:pass@maze.example",
            "https://maze.example?token=x",
            "not-a-url",
        ):
            with self.assertRaises(ValueError):
                mc._validate_base_url(bad)

    def test_ttl_nonce_fingerprint(self) -> None:
        self.assertEqual(mc._validate_ttl(60), 60)
        for bad in (0, 59, mc.MAX_TTL_SECONDS + 1, True, "60"):
            with self.assertRaises(ValueError):
                mc._validate_ttl(bad)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            mc._validate_nonce("short")
        with self.assertRaises(ValueError):
            mc._validate_fingerprint("ABC")

    def test_canonical_json_rejects_nan(self) -> None:
        with self.assertRaises(ValueError):
            mc.canonical_json({"value": float("nan")})


class ProtocolTests(ServerTestCase):
    def test_register_sends_only_safe_fields(self) -> None:
        identity = make_identity(role="delegated")
        response = self.client(identity).register()
        self.assertEqual(response["status"], "pending")
        body = self.state.requests[-1]["body"]
        self.assertEqual(
            set(body), {"device_id", "hardware_fingerprint", "public_key"}
        )
        self.assertEqual(body["device_id"], identity.device_id)
        self.assertEqual(body["hardware_fingerprint"], identity.fingerprint)
        self.assertEqual(
            body["public_key"], base64.b64encode(identity.dsa_public_key).decode()
        )
        self.assertEqual(self.state.requests[-1]["path"], "/device/register")
        serialized = json.dumps(self.state.requests[-1])
        self.assertNotIn("private", serialized.lower())
        self.assertNotIn("passphrase", serialized.lower())

    def test_register_requires_pending_status(self) -> None:
        self.state.responses["/device/register"] = (200, {"status": "approved"})
        with self.assertRaises(mc.ProtocolError):
            self.client().register()

    def test_approve_owner_signature_and_payload(self) -> None:
        identity = make_identity(role="owner")
        nonce = "challenge_nonce_0123456789abcdef"
        fp = mc.compute_hardware_fingerprint()
        response = self.client(identity).approve_device(
            challenge=nonce,
            target_fingerprint=fp,
            role="delegated",
            scopes=("telemetry:read", "config:read", "telemetry:read"),
            ttl_seconds=3600,
        )
        self.assertEqual(response["status"], "approved")
        req = self.state.requests[-1]
        self.assertEqual(req["path"], "/device/approve")
        body = req["body"]
        self.assertEqual(body["owner_device_id"], identity.device_id)
        self.assertEqual(body["challenge"], nonce)
        self.assertEqual(body["target_fingerprint"], fp)
        self.assertEqual(body["role"], "delegated")
        self.assertEqual(body["scopes"], ["config:read", "telemetry:read"])
        self.assertEqual(body["ttl_seconds"], 3600)
        expected_signed = {
            "type": "maze-device-approval-v1",
            "owner_device_id": identity.device_id,
            "challenge": nonce,
            "target_fingerprint": fp,
            "role": "delegated",
            "scopes": ["config:read", "telemetry:read"],
            "ttl_seconds": 3600,
        }
        expected_sig = hmac.new(
            identity.dsa_private_key, mc.canonical_json(expected_signed), hashlib.sha256
        ).digest()
        self.assertEqual(base64.b64decode(body["signature"]), expected_sig)

    def test_delegated_device_cannot_approve_or_mint(self) -> None:
        client = self.client(make_identity(role="delegated"))
        with self.assertRaises(PermissionError):
            client.approve_device(
                challenge="challenge_nonce_0123456789abcdef",
                target_fingerprint=mc.compute_hardware_fingerprint(),
                role="delegated",
                scopes=["device:connect"],
                ttl_seconds=300,
            )
        with self.assertRaises(PermissionError):
            client.mint_key(scopes=["device:connect"], ttl_seconds=300)
        self.assertEqual(self.state.requests, [])

    def test_approve_validation_happens_before_request(self) -> None:
        client = self.client()
        with self.assertRaises(ValueError):
            client.approve_device(
                challenge="short",
                target_fingerprint=mc.compute_hardware_fingerprint(),
                role="delegated",
                scopes=["device:connect"],
                ttl_seconds=300,
            )
        with self.assertRaises(ValueError):
            client.approve_device(
                challenge="challenge_nonce_0123456789abcdef",
                target_fingerprint=mc.compute_hardware_fingerprint(),
                role="admin",
                scopes=["device:connect"],
                ttl_seconds=300,
            )
        self.assertEqual(self.state.requests, [])

    def test_mint_key_signs_fresh_nonce_and_validates_response(self) -> None:
        identity = make_identity(role="owner")
        client = self.client(identity)
        fp = mc.compute_hardware_fingerprint()
        first = client.mint_key(
            scopes=("tools:invoke",), ttl_seconds=900, target_fingerprint=fp
        )
        second = client.mint_key(
            scopes=("tools:invoke",), ttl_seconds=900, target_fingerprint=fp
        )
        self.assertEqual(first["access_key"], second["access_key"])
        r1, r2 = self.state.requests[0]["body"], self.state.requests[1]["body"]
        self.assertNotEqual(r1["nonce"], r2["nonce"])
        self.assertEqual(r1["owner_device_id"], identity.device_id)
        self.assertEqual(r1["target_fingerprint"], fp)
        self.assertEqual(r1["ttl_seconds"], 900)
        expected_signed = {
            "type": "maze-key-mint-v1",
            "owner_device_id": identity.device_id,
            "nonce": r1["nonce"],
            "scopes": ["tools:invoke"],
            "ttl_seconds": 900,
            "target_fingerprint": fp,
        }
        expected_sig = hmac.new(
            identity.dsa_private_key, mc.canonical_json(expected_signed), hashlib.sha256
        ).digest()
        self.assertEqual(base64.b64decode(r1["signature"]), expected_sig)
        self.assertNotIn("dsa_private_key", json.dumps(r1))

    def test_mint_key_rejects_missing_access_key(self) -> None:
        self.state.responses["/device/mint-key"] = (200, {"access_key": "short"})
        with self.assertRaises(mc.ProtocolError):
            self.client().mint_key(scopes=["device:connect"], ttl_seconds=300)

    def test_http_error_is_reported_without_body_dump(self) -> None:
        self.state.responses["/device/register"] = (
            403,
            {"error": "device not approved", "code": "pending_device"},
        )
        with self.assertRaises(mc.ApiError) as ctx:
            self.client().register()
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "pending_device")
        self.assertIn("device not approved", str(ctx.exception))

    def test_redirects_are_not_followed(self) -> None:
        self.state.redirect = True
        with self.assertRaises(mc.ApiError) as ctx:
            self.client().register()
        self.assertEqual(ctx.exception.status, 302)

    def test_network_failure_is_wrapped(self) -> None:
        client = mc.DeviceClient(
            "https://127.0.0.1:1", FakeVault(make_identity()), backend=FakeBackend(), timeout=0.5
        )
        with self.assertRaises(mc.NetworkError):
            client.register()

    def test_register_refuses_changed_hardware_fingerprint(self) -> None:
        identity = make_identity()
        with mock.patch.object(mc, "compute_hardware_fingerprint", return_value="0" * 64):
            with self.assertRaises(mc.MazeClientError):
                self.client(identity).register()
        self.assertEqual(self.state.requests, [])

    def test_mint_key_rejects_whitespace_in_access_key(self) -> None:
        self.state.responses["/device/mint-key"] = (
            200,
            {"access_key": "valid_looking_key with space"},
        )
        with self.assertRaises(mc.ProtocolError):
            self.client().mint_key(scopes=["device:connect"], ttl_seconds=300)

    def test_non_finite_json_response_is_rejected(self) -> None:
        self.state.responses["/device/register"] = (200, {"status": float("nan")})
        with self.assertRaises(mc.ProtocolError):
            self.client().register()

    def test_oversized_response_is_rejected(self) -> None:
        self.state.responses["/device/register"] = (
            200,
            {"status": "pending", "padding": "x" * (mc.MAX_RESPONSE_BYTES + 1)},
        )
        with self.assertRaises(mc.ProtocolError):
            self.client().register()


class CliTests(unittest.TestCase):
    def test_fingerprint_command_outputs_only_fingerprint(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = mc.main(["fingerprint"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(set(payload), {"hardware_fingerprint"})
        self.assertRegex(payload["hardware_fingerprint"], r"^[0-9a-f]{64}$")

    def test_init_without_crypto_backend_fails_closed_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = Path(tmp) / "vault.json"
            old_pass = os.environ.get(mc.PASSPHRASE_ENV)
            old_crypto = sys.modules.get("crypto_core", ...)
            os.environ[mc.PASSPHRASE_ENV] = "a sufficiently long passphrase"
            sys.modules["crypto_core"] = None  # type: ignore[assignment]
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err):
                    code = mc.main(
                        ["--vault", str(vault_path), "init", "--role", "owner"]
                    )
            finally:
                if old_pass is None:
                    os.environ.pop(mc.PASSPHRASE_ENV, None)
                else:
                    os.environ[mc.PASSPHRASE_ENV] = old_pass
                if old_crypto is ...:
                    sys.modules.pop("crypto_core", None)
                else:
                    sys.modules["crypto_core"] = old_crypto  # type: ignore[assignment]
            self.assertEqual(code, 1)
            self.assertIn("error:", err.getvalue())
            self.assertFalse(vault_path.exists())


class HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.passphrase = "correct horse battery staple"
        self.identity = make_identity(role="owner", scopes=("device:connect",))

    def test_existing_parent_permissions_are_preserved(self) -> None:
        parent = Path(self.tmp.name) / "shared"
        parent.mkdir(mode=0o750)
        if os.name == "posix":
            os.chmod(parent, 0o750)
        path = parent / "vault.json"
        vault = mc.Vault(path, passphrase=self.passphrase, kdf_iterations=100_000)
        vault.create(self.identity)
        self.assertTrue(path.exists())
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_world_writable_parent_is_rejected(self) -> None:
        parent = Path(self.tmp.name) / "open"
        parent.mkdir()
        path = parent / "vault.json"
        vault = mc.Vault(path, passphrase=self.passphrase, kdf_iterations=100_000)
        if os.name != "posix":
            vault.create(self.identity)
            self.assertTrue(path.exists())
            return
        os.chmod(parent, 0o777)
        with self.assertRaises(mc.VaultError):
            vault.create(self.identity)
        self.assertFalse(path.exists())

    def test_symlink_vault_target_is_rejected(self) -> None:
        parent = Path(self.tmp.name) / "nested"
        parent.mkdir(mode=0o700)
        target = Path(self.tmp.name) / "target.json"
        target.write_text("{}")
        if os.name == "posix":
            os.chmod(target, 0o600)
        link = parent / "vault.json"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.assertTrue(target.exists())
            return
        vault = mc.Vault(link, passphrase=self.passphrase, kdf_iterations=100_000)
        with self.assertRaises(mc.VaultError):
            vault.create(self.identity, overwrite=True)
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_text(), "{}")

    def test_empty_key_material_is_rejected(self) -> None:
        payload = self.identity.to_payload()
        for field in (
            "dsa_public_key",
            "dsa_private_key",
            "kem_public_key",
            "kem_private_key",
        ):
            bad = dict(payload)
            bad[field] = ""
            with self.assertRaises(mc.VaultError):
                mc.ClientIdentity.from_payload(bad)

    def test_surrogate_passphrase_fails_closed(self) -> None:
        path = Path(self.tmp.name) / "nested" / "vault.json"
        vault = mc.Vault(
            path, passphrase="bad\ud800pass", kdf_iterations=100_000
        )
        with self.assertRaises(mc.VaultError):
            vault.create(self.identity)
        self.assertFalse(path.exists())

    def test_strict_json_rejects_duplicate_keys(self) -> None:
        with self.assertRaises(ValueError):
            mc._load_json_strict(b'{"status":"pending","status":"approved"}')
        self.assertEqual(mc._load_json_strict(b'{"a":1}'), {"a": 1})

    def test_http_error_body_is_rejected_and_closed(self) -> None:
        fp = io.BytesIO(b'{"error":"first","error":"second"}')
        exc = urllib.error.HTTPError(
            "https://maze.example", 400, "Bad Request", {}, fp
        )
        with self.assertRaises(mc.ApiError) as ctx:
            mc.DeviceClient._raise_api_error(exc)
        self.assertEqual(ctx.exception.message, "")
        self.assertTrue(fp.closed)

    def test_base_url_rejects_controls_traversal_and_bad_ports(self) -> None:
        for bad in (
            "https://maze.example/\r\nX-Test: 1",
            "https://maze.example/with space",
            "https://maze.example\\@evil.example",
            "https://maze.example/a/../b",
            "https://maze.example/%2e%2e/b",
            "https://maze.example:0",
            "https://maze.example:99999",
            "https://maze.example:notaport",
        ):
            with self.assertRaises(ValueError):
                mc._validate_base_url(bad)


if __name__ == "__main__":
    unittest.main()
