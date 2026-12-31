"""Unit tests for Phase 9 API Security Analyzer coverage enhancements."""

from __future__ import annotations

import re
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "phase6"

from app.analyzers.api_analyzer import APISecurityAnalyzer  # noqa: E402
from app.models.enums import AssessmentType, InputType, Severity  # noqa: E402
from app.scanners.base import ScannerInput  # noqa: E402
from app.services.finding_normalizer import normalize_and_deduplicate_findings  # noqa: E402


def _run_spec(path: Path, display_name: str | None = None):
    return APISecurityAnalyzer().execute(
        ScannerInput(
            assessment_id="asm_p9_api",
            assessment_type=AssessmentType.API_SECURITY,
            input_type=InputType.API_SPEC,
            input_reference=str(path),
            timeout_seconds=10,
            options={
                "primary_path": str(path),
                "display_name": display_name or path.name,
            },
        )
    )


def _run_inline_spec(doc: dict, suffix: str = ".yaml"):
    with tempfile.TemporaryDirectory(prefix="websentry_p9_spec_") as tmp:
        p = Path(tmp) / f"spec{suffix}"
        p.write_text(yaml.safe_dump(doc), encoding="utf-8")
        return _run_spec(p, display_name=p.name)


class Phase9APISecurityAnalyzerTests(unittest.TestCase):
    """Verify all 7 Phase 9 coverage rules without false positives or network calls."""

    def test_synthetic_phase9_fixture_findings_and_global_inheritance(self) -> None:
        fixture = FIXTURES_DIR / "api_phase9_test.yaml"
        with patch.object(
            socket, "create_connection", side_effect=AssertionError("Network forbidden")
        ):
            res = _run_spec(fixture, display_name="websentry_api_security_test.yaml")

        by_title = {f.title: f for f in res.findings}

        # 1. Global security inheritance preserved — ZERO false missing-auth findings.
        self.assertFalse(any("No Security Schemes" in t for t in by_title))
        self.assertFalse(any("Global Security Requirement Not Documented" in t for t in by_title))
        self.assertFalse(any("Explicit Empty Security Override" in t for t in by_title))
        self.assertEqual(res.raw_summary["inherited_global_operations"], 5)
        self.assertEqual(res.raw_summary["global_security_schemes"], ["ApiKeyAuth"])
        self.assertTrue(
            any("5 operation(s) inherited top-level security requirement(s) (ApiKeyAuth)" in line for line in res.logs)
        )

        # 2. Undeclared path-template parameter: flagged on DELETE only, NOT GET.
        self.assertIn("Undeclared Path Parameter '{userId}' on DELETE /users/{userId}", by_title)
        self.assertEqual(
            by_title["Undeclared Path Parameter '{userId}' on DELETE /users/{userId}"].severity,
            Severity.LOW,
        )
        self.assertNotIn("Undeclared Path Parameter '{userId}' on GET /users/{userId}", by_title)

        # 3. Unconstrained query & path parameters + wildcard default on /search?q=*.
        self.assertIn("Unconstrained String Path Parameter 'userId' on GET /users/{userId}", by_title)
        self.assertEqual(
            by_title["Unconstrained String Path Parameter 'userId' on GET /users/{userId}"].severity,
            Severity.INFORMATIONAL,
        )
        self.assertIn("Unconstrained String Query Parameter 'q' on GET /search", by_title)
        self.assertIn("Wildcard Default Value on Query Parameter 'q' on GET /search", by_title)
        self.assertEqual(
            by_title["Wildcard Default Value on Query Parameter 'q' on GET /search"].severity,
            Severity.LOW,
        )
        self.assertIn(
            "does not prove a runtime injection or denial-of-service",
            by_title["Wildcard Default Value on Query Parameter 'q' on GET /search"].description.lower(),
        )

        # 4. Administrative endpoint manual-review notice on GET /admin/reports.
        self.assertIn("Administrative Endpoint Authorization Review on GET /admin/reports", by_title)
        admin_f = by_title["Administrative Endpoint Authorization Review on GET /admin/reports"]
        self.assertEqual(admin_f.severity, Severity.INFORMATIONAL)
        self.assertIn("cannot confirm whether runtime authorization is absent", admin_f.description.lower())

        # 5. Destructive operation review on DELETE /users/{userId} (missing 403/429 docs).
        self.assertIn(
            "Destructive Operation Missing 403/429 Documentation on DELETE /users/{userId}",
            by_title,
        )
        del_f = by_title["Destructive Operation Missing 403/429 Documentation on DELETE /users/{userId}"]
        self.assertEqual(del_f.severity, Severity.INFORMATIONAL)
        self.assertIn("documentation/hardening observation", del_f.description.lower())

        # 6. Informational object-level auth reminder (explicitly disclaims static BOLA/IDOR).
        for op in ("GET /users/{userId}", "DELETE /users/{userId}"):
            key = f"Object-Level Authorization Verification Reminder on {op}"
            self.assertIn(key, by_title)
            self.assertEqual(by_title[key].severity, Severity.INFORMATIONAL)
            self.assertIn(
                "bola/idor cannot be confirmed through static openapi analysis",
                by_title[key].description.lower(),
            )

        # 7. API-key-only authorization depth note on privileged/destructive ops.
        for op in ("DELETE /users/{userId}", "GET /admin/reports"):
            key = f"API-Key-Only Authorization Scope Review on {op}"
            self.assertIn(key, by_title)
            self.assertEqual(by_title[key].severity, Severity.INFORMATIONAL)
            self.assertIn("not inherently insecure", by_title[key].description.lower())

        # 8. No invented CVE/CWE/WASC identifiers anywhere in findings.
        for finding in res.findings:
            blob = f"{finding.title} {finding.category} {finding.description} {finding.evidence}"
            self.assertIsNone(re.search(r"\b(?:CVE|CWE|WASC)-\d+", blob), blob)

        # 9. Normalizer & deduplicator accept all emitted findings cleanly.
        docs, dropped = normalize_and_deduplicate_findings(
            assessment_id="asm_p9_api",
            findings=res.findings,
            owner_user_id="usr_p9",
        )
        self.assertEqual(dropped, 0)
        self.assertEqual(len(docs), len(res.findings))

    def test_path_item_declared_parameter_is_not_flagged_missing(self) -> None:
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Shared Path Param API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "clientCredentials": {
                                "tokenUrl": "https://auth.example.com/token",
                                "scopes": {"items:write": "Modify items"},
                            }
                        },
                    }
                }
            },
            "security": [{"oauth": ["items:write"]}],
            "paths": {
                "/items/{slug}": {
                    "parameters": [
                        {
                            "name": "slug",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "maxLength": 64, "pattern": "^[a-z0-9-]+$"},
                        }
                    ],
                    "get": {"responses": {"200": {"description": "ok"}}},
                    "delete": {
                        "responses": {
                            "204": {"description": "deleted"},
                            "403": {"description": "forbidden"},
                            "429": {"description": "rate limited"},
                        }
                    },
                }
            },
        }
        res = _run_inline_spec(doc)
        self.assertEqual(res.findings, [])
        self.assertEqual(res.raw_summary["inherited_global_operations"], 2)
        self.assertTrue(
            any("No static specification weaknesses identified" in line for line in res.logs)
        )

    def test_clean_constrained_spec_and_zero_finding_transparency(self) -> None:
        res = _run_spec(FIXTURES_DIR / "api_clean.yaml")
        self.assertEqual(res.findings, [])
        self.assertEqual(res.raw_summary["inherited_global_operations"], 1)
        self.assertTrue(
            any("Global security inheritance active" in line for line in res.logs)
        )
        self.assertTrue(
            any("No static specification weaknesses identified" in line for line in res.logs)
        )

        # Admin endpoint with OAuth2 scopes + 403 + 429 must not trigger admin/API-key warnings.
        constrained_admin = {
            "openapi": "3.0.3",
            "info": {"title": "Scoped Admin API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "clientCredentials": {
                                "tokenUrl": "https://auth.example.com/token",
                                "scopes": {"admin:read": "Read admin reports"},
                            }
                        },
                    }
                }
            },
            "security": [{"oauth": ["admin:read"]}],
            "paths": {
                "/admin/reports": {
                    "get": {
                        "parameters": [
                            {
                                "name": "format",
                                "in": "query",
                                "schema": {"type": "string", "enum": ["csv", "pdf"]},
                            }
                        ],
                        "responses": {
                            "200": {"description": "ok"},
                            "403": {"description": "forbidden"},
                            "429": {"description": "too many requests"},
                        },
                    }
                }
            },
        }
        admin_res = _run_inline_spec(constrained_admin)
        self.assertEqual(admin_res.findings, [])

    def test_malformed_remote_ref_and_deeply_nested_local_ref_safety(self) -> None:
        # Malformed YAML rejected cleanly.
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "broken.yaml"
            bad.write_text("openapi: 3.0.3\npaths: [unclosed", encoding="utf-8")
            with self.assertRaises(ValueError):
                _run_spec(bad)

        # Remote $ref and cyclic/deeply nested local $ref must never hang or hit network.
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Ref Safety API", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {
                "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
                "schemas": {
                    "LoopA": {"$ref": "#/components/schemas/LoopB"},
                    "LoopB": {"$ref": "#/components/schemas/LoopA"},
                },
            },
            "security": [{"bearerAuth": []}],
            "paths": {
                "/records": {
                    "get": {
                        "parameters": [
                            {"$ref": "https://evil.example/remote-param.yaml"},
                            {
                                "name": "filter",
                                "in": "query",
                                "schema": {"$ref": "#/components/schemas/LoopA"},
                            },
                        ],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        with patch.object(
            socket, "create_connection", side_effect=AssertionError("Remote ref forbidden")
        ):
            res = _run_inline_spec(doc)
        self.assertEqual(res.findings, [])


if __name__ == "__main__":
    unittest.main()
