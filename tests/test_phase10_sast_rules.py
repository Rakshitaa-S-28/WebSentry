"""Phase 10 regression tests for Semgrep CE SAST detection coverage."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.models.enums import AssessmentType, InputType, Severity  # noqa: E402
from app.scanners.base import ScannerInput  # noqa: E402
from app.scanners.semgrep_scanner import (  # noqa: E402
    DEFAULT_RULES_PATH,
    SemgrepScanner,
    resolve_semgrep_executable,
)


def _rule_map(findings) -> dict[str, list]:
    grouped: dict[str, list] = {}
    for f in findings:
        rule_id = "unknown"
        for line in f.evidence.splitlines():
            if line.startswith("Rule ID: "):
                rule_id = line[len("Rule ID: "):].strip()
                break
        grouped.setdefault(rule_id, []).append(f)
    return grouped


def _scan_code(code: str, filename: str = "sample.py"):
    scanner = SemgrepScanner()
    with tempfile.TemporaryDirectory(prefix="websentry_p10_sast_") as tmp:
        p = Path(tmp) / filename
        p.write_text(code, encoding="utf-8")
        return scanner.execute(
            ScannerInput(
                assessment_id="asm_p10_sast",
                assessment_type=AssessmentType.SAST,
                input_type=InputType.SOURCE_CODE,
                input_reference=str(p),
                timeout_seconds=60,
                options={"primary_path": str(p), "display_name": filename},
            )
        )


_RUN_LIVE = os.getenv("RUN_LIVE_SEMGREP_CLI", "").strip().lower() in {"1", "true", "yes"}


@unittest.skipUnless(
    _RUN_LIVE and resolve_semgrep_executable() is not None and DEFAULT_RULES_PATH.is_file(),
    "Real Semgrep CLI rule-pack test skipped (set RUN_LIVE_SEMGREP_CLI=1).",
)
class Phase10SemgrepRulePackTests(unittest.TestCase):
    """Validates all Phase 10 positive, negative, redaction, and dedup cases offline."""

    def test_positive_cases_and_exact_no_duplicates(self) -> None:
        code = (
            "import httpx, requests, sqlite3, urllib.request\n"
            "from markupsafe import Markup\n"
            "from django.utils.safestring import mark_safe\n"
            "from flask import render_template_string\n"
            "\n"
            "def sqli_indirect(db, username):\n"
            "    conn = sqlite3.connect(db)\n"
            "    query = \"SELECT * FROM users WHERE username = '\" + username + \"'\"\n"
            "    return conn.execute(query).fetchone()\n"
            "\n"
            "def sqli_inline(cur, uid):\n"
            "    cur.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n"
            "\n"
            "API_TOKEN = \"demo_tok_9876543210\"\n"
            "DATABASE_PASSWORD = \"NotRealDbPass!2026\"\n"
            "\n"
            "def xss_concat(bio):\n"
            "    return \"<div>\" + bio + \"</div>\"\n"
            "\n"
            "def xss_helpers(val):\n"
            "    _a = mark_safe(val)\n"
            "    _b = Markup(val)\n"
            "    return render_template_string(val)\n"
            "\n"
            "def ssrf_dynamic(url):\n"
            "    requests.get(url, timeout=5)\n"
            "    httpx.get(url, timeout=5)\n"
            "    return urllib.request.urlopen(url, timeout=5)\n"
            "\n"
            "def tls_disabled():\n"
            "    requests.get(\"https://example.test\", verify=False, timeout=5)\n"
            "    requests.post(\"https://example.test\", verify=False, timeout=5)\n"
            "    httpx.get(\"https://example.test\", verify=False, timeout=5)\n"
            "    return httpx.Client(verify=False)\n"
        )
        res = _scan_code(code, "positive_p10.py")
        grouped = _rule_map(res.findings)

        # 1. SQLi taint mode catches both indirect and inline execution.
        sqli = grouped.get("websentry.python.sqli.execute-fstring", [])
        self.assertEqual(len(sqli), 2, f"SQLi findings: {[f.affected_component for f in sqli]}")
        self.assertTrue(all(f.severity == Severity.HIGH for f in sqli))

        # 2. Hardcoded credential assignments (2 vars, Medium, secret values redacted).
        creds = grouped.get("websentry.python.secrets.hardcoded-credential-assignment", [])
        self.assertEqual(len(creds), 2, f"Cred findings: {[f.affected_component for f in creds]}")
        self.assertTrue(all(f.severity == Severity.MEDIUM for f in creds))
        self.assertNotIn("websentry.generic.secrets.hardcoded-high-confidence-token", grouped)
        serialized = " ".join(
            f"{f.title} {f.description} {f.evidence} {f.remediation}" for f in res.findings
        )
        self.assertNotIn("demo_tok_9876543210", serialized)
        self.assertNotIn("NotRealDbPass!2026", serialized)

        # 3. XSS: 1 concat hit (NO double match!) + 3 helpers = 4 hits, Medium, LOW confidence.
        xss = grouped.get("websentry.python.xss.dynamic-html-string", [])
        self.assertEqual(len(xss), 4, f"XSS findings: {[f.affected_component for f in xss]}")
        self.assertTrue(all(f.severity == Severity.MEDIUM for f in xss))
        self.assertIn("Confidence: LOW", xss[0].evidence)
        self.assertIn("depends on how the output is rendered", xss[0].description.lower())

        # 4. SSRF: exactly 3 dynamic URL calls — literal URLs NOT flagged as SSRF.
        ssrf = grouped.get("websentry.python.ssrf.unvalidated-request-url", [])
        self.assertEqual(len(ssrf), 3, f"SSRF findings: {[f.affected_component for f in ssrf]}")
        self.assertTrue(all(f.severity == Severity.MEDIUM for f in ssrf))
        self.assertIn("Confidence: LOW", ssrf[0].evidence)
        self.assertIn("depends on caller control", ssrf[0].description.lower())

        # 5. TLS verify=False: 4 matches, High, HIGH confidence.
        tls = grouped.get("websentry.python.tls.verify-false", [])
        self.assertEqual(len(tls), 4, f"TLS findings: {[f.affected_component for f in tls]}")
        self.assertTrue(all(f.severity == Severity.HIGH for f in tls))
        self.assertIn("Confidence: HIGH", tls[0].evidence)

    def test_negative_clean_patterns_and_no_vendor_token_duplication(self) -> None:
        clean_code = (
            "import html, httpx, os, requests, sqlite3\n"
            "\n"
            "API_TOKEN = os.getenv(\"API_TOKEN\", \"\")\n"
            "PASSWORD = \"changeme\"\n"
            "SECRET_KEY = \"placeholder\"\n"
            "AUTH_TOKEN = \"\"\n"
            "\n"
            "def safe_db(db, uid):\n"
            "    conn = sqlite3.connect(db)\n"
            "    return conn.execute(\"SELECT id FROM users WHERE id = ?\", (uid,)).fetchone()\n"
            "\n"
            "def safe_text(name, bio):\n"
            "    _msg = \"hello \" + name\n"
            "    return html.escape(bio)\n"
            "\n"
            "def safe_http():\n"
            "    requests.get(\"https://example.test\", verify=True, timeout=5)\n"
            "    requests.post(\"https://example.test\", verify=\"/etc/ssl/ca.pem\", timeout=5)\n"
            "    httpx.get(\"https://example.test\", timeout=5)\n"
            "    return httpx.Client(verify=True)\n"
        )
        res = _scan_code(clean_code, "clean_p10.py")
        self.assertEqual(
            res.findings,
            [],
            f"Unexpected false positives: {[(f.title, f.evidence) for f in res.findings]}",
        )

        # Vendor-prefix token must fire ONLY the high-confidence rule (no duplicate!).
        vendor_code = 'API_KEY = "sk-FAKEVENDORKEY0123456789ABCDEFGH"\n'
        vendor_res = _scan_code(vendor_code, "vendor_token.py")
        grouped = _rule_map(vendor_res.findings)
        self.assertEqual(len(grouped.get("websentry.generic.secrets.hardcoded-high-confidence-token", [])), 1)
        self.assertNotIn("websentry.python.secrets.hardcoded-credential-assignment", grouped)
        self.assertNotIn("FAKEVENDORKEY0123456789ABCDEFGH", str(vendor_res.findings))


if __name__ == "__main__":
    unittest.main()
