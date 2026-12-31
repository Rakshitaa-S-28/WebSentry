"""Unit and mock-API tests for Phase 5 Stages 5B & 5C (StorageService & uploads API).

All tests use an isolated temporary directory and an in-memory fake database;
they never touch the real uploads directory or any MongoDB server.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from app.config.settings import Settings, settings as global_settings  # noqa: E402
from app.database.repositories import (  # noqa: E402
    AssessmentRepository,
    ScanLogRepository,
    UserRepository,
)
from app.main import app  # noqa: E402
from app.models.enums import InputType  # noqa: E402
from app.routes.assessments import (  # noqa: E402
    get_assessment_service,
    get_scan_log_service,
)
from app.routes.auth import get_auth_service, get_current_user  # noqa: E402
from app.services.assessment_service import AssessmentService  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402
from app.services.scan_log_service import ScanLogService  # noqa: E402
from app.services.storage_service import StorageService  # noqa: E402
from app.utils.file_validation import PayloadTooLargeError  # noqa: E402
from app.utils.rate_limit import assessment_rate_limiter  # noqa: E402
from test_repositories_and_apis import _FakeCollection, _FakeDatabase  # noqa: E402

_ALICE = {"user_id": "usr_alice_5c", "email": "alice5c@example.com", "is_active": True}
_BOB = {"user_id": "usr_bob_5c", "email": "bob5c@example.com", "is_active": True}


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class _FailingCreateRepo(AssessmentRepository):
    """Simulates a database write failure so we can verify disk rollback."""

    def create(self, document):  # type: ignore[override]
        raise RuntimeError("Simulated DB outage during insert")


class StorageServiceAndUploadApiTests(unittest.TestCase):
    """Verify isolated storage, streaming limits, rollback, and upload routes."""

    def setUp(self) -> None:
        assessment_rate_limiter.reset()
        self._tmp = tempfile.TemporaryDirectory()
        self.upload_root = Path(self._tmp.name) / "uploads"
        self.upload_root.mkdir(parents=True, exist_ok=True)
        self.test_settings = Settings(
            upload_dir=self.upload_root,
            max_upload_size_mb=1,
            max_extracted_size_mb=5,
            max_archive_files=50,
            max_archive_compression_ratio=50,
            url_dns_resolve_check=False,
            assessment_rate_limit_per_min=10,
        )
        self.storage = StorageService(self.test_settings)
        self.db = _FakeDatabase()
        self.db._cols["users"] = _FakeCollection("email")
        self.asm_repo = AssessmentRepository(self.db)
        self.log_repo = ScanLogRepository(self.db)
        self.service = AssessmentService(
            self.asm_repo,
            app_settings=self.test_settings,
            storage_service=self.storage,
        )
        self.current_user = _ALICE
        app.dependency_overrides[get_auth_service] = lambda: AuthService(
            UserRepository(self.db)
        )
        app.dependency_overrides[get_assessment_service] = lambda: self.service
        app.dependency_overrides[get_scan_log_service] = lambda: ScanLogService(
            self.asm_repo, self.log_repo
        )
        app.dependency_overrides[get_current_user] = lambda: self.current_user
        self.client = TestClient(app)

    def tearDown(self) -> None:
        assessment_rate_limiter.reset()
        app.dependency_overrides.clear()
        self._tmp.cleanup()

    def test_storage_uuid_filename_sha256_and_isolation(self) -> None:
        payload = b"print('hello websentry')\n"
        result = self.storage.store_upload(
            user_id="usr_alice",
            assessment_id="asm_store1",
            input_type=InputType.SOURCE_CODE,
            original_filename="../../evil/my_app.py",
            content_type="text/x-python",
            stream=io.BytesIO(payload),
        )
        self.assertEqual(result.display_name, "my_app.py")
        self.assertEqual(result.sha256, hashlib.sha256(payload).hexdigest())
        self.assertEqual(result.size_bytes, len(payload))
        self.assertNotIn("my_app", result.logical_reference)
        self.assertTrue(result.logical_reference.startswith("uploads/usr_alice/asm_store1/"))
        self.assertNotIn(str(self.upload_root), json.dumps(result.to_metadata_dict()))

        stored_dir = self.upload_root / "usr_alice" / "asm_store1"
        stored_files = list(stored_dir.iterdir())
        self.assertEqual(len(stored_files), 1)
        self.assertEqual(stored_files[0].suffix, ".py")
        self.assertNotEqual(stored_files[0].name, "my_app.py")

    def test_storage_streaming_limit_and_cleanup(self) -> None:
        oversized = b"a" * (1024 * 1024 + 1024)
        with self.assertRaises(PayloadTooLargeError):
            self.storage.store_upload(
                user_id="usr_alice",
                assessment_id="asm_big",
                input_type=InputType.SOURCE_CODE,
                original_filename="big.py",
                content_type="text/x-python",
                stream=io.BytesIO(oversized),
            )
        self.assertEqual(list(self.upload_root.iterdir()), [])

    def test_storage_rollback_when_db_insert_fails(self) -> None:
        from app.models.enums import AssessmentType

        failing_service = AssessmentService(
            _FailingCreateRepo(self.db),
            app_settings=self.test_settings,
            storage_service=self.storage,
        )
        with self.assertRaises(RuntimeError):
            failing_service.create_file_assessment(
                owner_user_id="usr_alice",
                assessment_type=AssessmentType.SAST,
                input_type=InputType.SOURCE_CODE,
                target_authorized=True,
                original_filename="app.py",
                content_type="text/x-python",
                stream=io.BytesIO(b"x = 1\n"),
            )
        self.assertEqual(list(self.upload_root.iterdir()), [])

    def test_upload_all_five_file_input_types_and_filter(self) -> None:
        openapi_yaml = (
            b"openapi: 3.0.3\n"
            b"info:\n"
            b"  title: Demo API\n"
            b"  version: '1.0'\n"
            b"paths:\n"
            b"  /health:\n"
            b"    get:\n"
            b"      responses:\n"
            b"        '200':\n"
            b"          description: ok\n"
        )
        har_json = json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {"method": "GET", "url": "https://example.com/"},
                            "response": {"status": 200},
                        }
                    ],
                }
            }
        ).encode("utf-8")
        zip_bytes = _make_zip_bytes(
            {"app/main.py": b"def run():\n    return True\n", "app/util.js": b"export const a = 1;\n"}
        )

        cases = [
            ("sast", "source_code", "project.zip", "application/zip", zip_bytes, 2),
            ("sca", "dependency_file", "requirements.txt", "text/plain", b"fastapi==0.143.2\n", 0),
            ("api_security", "api_spec", "openapi.yaml", "application/yaml", openapi_yaml, 0),
            ("http_analysis", "http_traffic", "capture.har", "application/json", har_json, 0),
            ("config_audit", "config_file", "nginx.conf", "text/plain", b"server { listen 80; }\n", 0),
        ]

        created_ids: list[str] = []
        for a_type, i_type, filename, mime, data, expected_extracted in cases:
            with self.subTest(input_type=i_type):
                res = self.client.post(
                    "/api/assessments/upload",
                    data={
                        "assessment_type": a_type,
                        "input_type": i_type,
                        "target_authorized": "true",
                    },
                    files={"file": (filename, data, mime)},
                )
                self.assertEqual(res.status_code, 201, msg=res.text)
                body = res.json()
                created_ids.append(body["assessment_id"])
                self.assertEqual(body["status"], "queued")
                self.assertTrue(body["target_authorized"])
                self.assertIsNotNone(body["authorization_confirmed_at"])
                meta = body["input_metadata"]
                self.assertEqual(meta["display_name"], filename)
                self.assertEqual(meta["size_bytes"], len(data))
                self.assertEqual(meta["sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(meta["extracted_files_count"], expected_extracted)
                self.assertNotIn(str(self.upload_root), res.text)

        filtered = self.client.get("/api/assessments?input_type=api_spec")
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.json()["total"], 1)
        self.assertEqual(filtered.json()["items"][0]["input_type"], "api_spec")

        # Cross-user isolation on uploaded assessment & logs
        self.current_user = _BOB
        self.assertEqual(
            self.client.get(f"/api/assessments/{created_ids[0]}").status_code,
            404,
        )
        self.assertEqual(
            self.client.get(f"/api/assessments/{created_ids[0]}/logs").status_code,
            404,
        )

    def test_upload_security_rejections(self) -> None:
        # Unauthenticated -> 401
        app.dependency_overrides.pop(get_current_user, None)
        unauth = self.client.post(
            "/api/assessments/upload",
            data={
                "assessment_type": "config_audit",
                "input_type": "config_file",
                "target_authorized": "true",
            },
            files={"file": ("nginx.conf", b"server {}\n", "text/plain")},
        )
        self.assertEqual(unauth.status_code, 401)
        app.dependency_overrides[get_current_user] = lambda: self.current_user

        # Missing target_authorized -> 400
        no_auth = self.client.post(
            "/api/assessments/upload",
            data={
                "assessment_type": "config_audit",
                "input_type": "config_file",
                "target_authorized": "false",
            },
            files={"file": ("nginx.conf", b"server {}\n", "text/plain")},
        )
        self.assertEqual(no_auth.status_code, 400)

        # Mismatched assessment_type / input_type -> 400
        mismatch = self.client.post(
            "/api/assessments/upload",
            data={
                "assessment_type": "dast",
                "input_type": "source_code",
                "target_authorized": "true",
            },
            files={"file": ("app.py", b"x = 1\n", "text/x-python")},
        )
        self.assertEqual(mismatch.status_code, 400)

        # Blocked .env and .exe -> 415
        for bad_name in (".env", ".env.production", "malware.exe"):
            res = self.client.post(
                "/api/assessments/upload",
                data={
                    "assessment_type": "config_audit",
                    "input_type": "config_file",
                    "target_authorized": "true",
                },
                files={"file": (bad_name, b"SECRET=1\n", "application/octet-stream")},
            )
            self.assertEqual(res.status_code, 415, msg=f"{bad_name}: {res.text}")

        # Oversized -> 413
        big = self.client.post(
            "/api/assessments/upload",
            data={
                "assessment_type": "sast",
                "input_type": "source_code",
                "target_authorized": "true",
            },
            files={"file": ("big.py", b"x = 1\n" * 200_000, "text/x-python")},
        )
        self.assertEqual(big.status_code, 413)

        # Disguised MZ executable renamed to .py -> 400
        mz = self.client.post(
            "/api/assessments/upload",
            data={
                "assessment_type": "sast",
                "input_type": "source_code",
                "target_authorized": "true",
            },
            files={"file": ("evil.py", b"MZ\x90\x00\x03\x00fake", "text/x-python")},
        )
        self.assertEqual(mz.status_code, 400)

        # Zip-slip archive -> 400 and clean disk
        evil_zip = _make_zip_bytes({"../../escape.txt": b"owned"})
        zip_slip = self.client.post(
            "/api/assessments/upload",
            data={
                "assessment_type": "sast",
                "input_type": "source_code",
                "target_authorized": "true",
            },
            files={"file": ("evil.zip", evil_zip, "application/zip")},
        )
        self.assertEqual(zip_slip.status_code, 400)
        self.assertEqual(list(self.upload_root.iterdir()), [])

    def test_assessment_rate_limit_returns_429_with_retry_after(self) -> None:
        limit = global_settings.assessment_rate_limit_per_min
        for idx in range(limit):
            res = self.client.post(
                "/api/assessments",
                json={
                    "assessment_type": "config_audit",
                    "input_type": "config_file",
                    "input_reference": f"configs/app_{idx}.conf",
                },
            )
            self.assertEqual(res.status_code, 201, msg=res.text)

        blocked = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "config_audit",
                "input_type": "config_file",
                "input_reference": "configs/extra.conf",
            },
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)


if __name__ == "__main__":
    unittest.main()
