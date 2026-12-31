"""Mock-based tests for database configuration, MongoDB lifecycle, and security helpers.

All tests in this module run WITHOUT a real MongoDB instance.
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

from pymongo.errors import ServerSelectionTimeoutError

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config.settings import Settings  # noqa: E402
from app.database.collections import (  # noqa: E402
    ALL_COLLECTIONS,
    build_index_specs,
)
from app.database.connection import (  # noqa: E402
    DatabaseUnavailableError,
    MongoDBManager,
)
from app.utils.security import (  # noqa: E402
    mask_mongodb_uri,
    resolve_safe_upload_path,
    validate_archive_member_path,
    validate_safe_file_reference,
    validate_url_target,
)


class DatabaseConfigAndLifecycleTests(unittest.TestCase):
    """Verify safe configuration, redaction, index specs, and graceful failures."""

    def test_settings_repr_hides_mongodb_uri(self) -> None:
        secret = "super-secret-password-123"
        cfg = Settings(
            mongodb_uri=f"mongodb+srv://alice:{secret}@cluster.example.net/websentry"
        )
        rendered = repr(cfg)
        self.assertNotIn(secret, rendered)
        self.assertNotIn("alice", rendered)
        self.assertIn("mongodb_configured=True", rendered)

    def test_mask_mongodb_uri_redacts_credentials(self) -> None:
        masked = mask_mongodb_uri(
            "mongodb+srv://alice:s3cr3t@cluster0.example.net/websentry"
        )
        self.assertNotIn("alice", masked)
        self.assertNotIn("s3cr3t", masked)
        self.assertIn("***:***@cluster0.example.net/websentry", masked)

    def test_unconfigured_mongodb_manager_starts_gracefully(self) -> None:
        manager = MongoDBManager(Settings(mongodb_uri=""))
        self.assertFalse(manager.is_configured)
        self.assertFalse(manager.connect())
        self.assertFalse(manager.is_connected)
        status = manager.health_status()
        self.assertEqual(status["status"], "not_configured")
        self.assertFalse(status["connected"])
        with self.assertRaises(DatabaseUnavailableError):
            manager.get_database()

    @patch("app.database.connection.MongoClient")
    def test_connect_failure_handled_without_leaking_credentials(
        self,
        mock_client_cls: MagicMock,
    ) -> None:
        secret = "my-atlas-pass-987"
        mock_client = MagicMock()
        mock_client.admin.command.side_effect = ServerSelectionTimeoutError(
            f"failed auth for user:{secret}"
        )
        mock_client_cls.return_value = mock_client

        cfg = Settings(
            mongodb_uri=f"mongodb+srv://user:{secret}@cluster.example.net/websentry"
        )
        manager = MongoDBManager(cfg)
        self.assertFalse(manager.connect())
        self.assertFalse(manager.is_connected)
        status = manager.health_status()
        self.assertEqual(status["status"], "unavailable")
        self.assertNotIn(secret, str(status))

    @patch("app.database.connection.ensure_indexes")
    @patch("app.database.connection.MongoClient")
    def test_connect_success_mocks_ping_and_indexes(
        self,
        mock_client_cls: MagicMock,
        mock_ensure_indexes: MagicMock,
    ) -> None:
        mock_client = MagicMock()
        mock_client.admin.command.return_value = {"ok": 1}
        mock_db = MagicMock()
        mock_client.__getitem__.return_value = mock_db
        mock_client_cls.return_value = mock_client

        manager = MongoDBManager(
            Settings(
                mongodb_uri="mongodb://localhost:27017",
                mongodb_db_name="websentry_test",
            )
        )
        self.assertTrue(manager.connect())
        self.assertTrue(manager.is_connected)
        mock_ensure_indexes.assert_called_once_with(mock_db)
        self.assertEqual(manager.health_status()["status"], "connected")
        manager.disconnect()
        self.assertFalse(manager.is_connected)
        mock_client.close.assert_called_once()

    def test_index_specs_cover_all_five_collections(self) -> None:
        specs = build_index_specs()
        self.assertEqual(
            set(specs.keys()),
            {"users", "assessments", "vulnerabilities", "scan_logs", "reports"},
        )
        self.assertEqual(set(ALL_COLLECTIONS), set(specs.keys()))


class SecurityHelperTests(unittest.TestCase):
    """Verify baseline SSRF, path traversal, and Zip-Slip protections."""

    def test_url_validation_allows_public_https(self) -> None:
        url = validate_url_target("https://example.com/app")
        self.assertEqual(url, "https://example.com/app")

    def test_url_validation_blocks_ssrf_and_bad_schemes(self) -> None:
        blocked = [
            "file:///etc/passwd",
            "ftp://example.com/file",
            "https://user:pass@example.com",
            "http://localhost:8000",
            "http://127.0.0.1:8000/admin",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://internal-service.internal/",
        ]
        for bad_url in blocked:
            with self.subTest(url=bad_url):
                with self.assertRaises(ValueError):
                    validate_url_target(bad_url)

    def test_url_validation_allows_private_only_when_explicit(self) -> None:
        url = validate_url_target(
            "http://127.0.0.1:8080/lab",
            allow_private_targets=True,
        )
        self.assertEqual(url, "http://127.0.0.1:8080/lab")

    def test_safe_file_reference_blocks_traversal_and_absolute_paths(self) -> None:
        self.assertEqual(
            validate_safe_file_reference("uploads/app-src/main.py"),
            "uploads/app-src/main.py",
        )
        for bad_ref in [
            "../../etc/passwd",
            "/etc/passwd",
            "C:\\Windows\\System32\\cmd.exe",
            "foo/bar\x00.txt",
        ]:
            with self.subTest(ref=bad_ref):
                with self.assertRaises(ValueError):
                    validate_safe_file_reference(bad_ref)

    def test_upload_and_archive_path_isolation(self) -> None:
        base = Path("E:/WebSentry/uploads")
        safe = resolve_safe_upload_path(base, "session-1/openapi.yaml")
        self.assertTrue(safe.is_relative_to(base.resolve()))
        with self.assertRaises(ValueError):
            validate_archive_member_path(base, "../reports/escape.pdf")


if __name__ == "__main__":
    unittest.main()
