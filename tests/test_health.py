"""Phase 1 backend smoke tests for WebSentry FastAPI scaffold."""

from pathlib import Path
import sys
import unittest

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402


class HealthEndpointTests(unittest.TestCase):
    """Verify root and health-check endpoints respond correctly."""

    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_root_endpoint(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["service"], "WebSentry")
        self.assertEqual(payload["status"], "running")
        self.assertEqual(payload["health"], "/api/health")

    def test_health_endpoint(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["service"], "WebSentry")
        self.assertIn("version", payload)
        self.assertIn("environment", payload)
        self.assertIn("database_configured", payload)
        self.assertIn("timestamp", payload)

    def test_cors_header_for_allowed_origin(self) -> None:
        response = self.client.get(
            "/api/health",
            headers={"Origin": "http://localhost:5173"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers.get("access-control-allow-origin"),
            "http://localhost:5173",
        )


if __name__ == "__main__":
    unittest.main()
