"""Phase 11 offline regression tests for OSV-Scanner advisory consolidation."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.models.enums import ScannerSource, Severity  # noqa: E402
from app.scanners.osv_scanner import (  # noqa: E402
    _parse_osv_json,
    compute_sca_canonical_fingerprint,
)
from app.services.finding_normalizer import (  # noqa: E402
    compute_finding_fingerprint,
    normalize_and_deduplicate_findings,
)

_COMMIT_SHA = "c45d7c49ea75133e52ab22a8e9e13173938e36ff"


def _pkg_block(name: str, version: str, ecosystem: str, vulns: list[dict], groups: list[dict] | None = None) -> dict:
    return {
        "package": {"name": name, "version": version, "ecosystem": ecosystem},
        "groups": groups or [],
        "vulnerabilities": vulns,
    }


def _osv_payload(packages: list[dict]) -> str:
    return json.dumps({"results": [{"source": {"type": "lockfile"}, "packages": packages}]})


class Phase11SCAAdvisoryConsolidationTests(unittest.TestCase):
    """Covers all 14 Phase 11 SCA deduplication and metadata-preservation checks."""

    def test_ghsa_and_pysec_merge_preserving_metadata_vectors_refs_and_fixes(self) -> None:
        pysec = {
            "id": "PYSEC-2026-2275",
            "aliases": ["CVE-2026-25645", "GHSA-gc5v-m9x4-r6x2"],
            "summary": "Requests advisory via PYSEC.",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"}],
            "affected": [
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [
                        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": _COMMIT_SHA}]},
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.33.0"}]},
                    ],
                }
            ],
            "references": [
                {"type": "WEB", "url": "https://github.com/psf/requests/releases/tag/v2.33.0"}
            ],
        }
        ghsa = {
            "id": "GHSA-gc5v-m9x4-r6x2",
            "aliases": ["CVE-2026-25645"],
            "summary": "Requests advisory via GHSA.",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:H/A:N"}],
            "affected": [
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.33.0"}]}
                    ],
                }
            ],
            "references": [
                {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-25645"}
            ],
        }
        raw = _osv_payload(
            [
                _pkg_block(
                    "requests",
                    "2.19.1",
                    "PyPI",
                    [pysec, ghsa],
                    groups=[
                        {"ids": ["PYSEC-2026-2275", "GHSA-gc5v-m9x4-r6x2"], "max_severity": "5.5"}
                    ],
                )
            ]
        )
        findings, scanned = _parse_osv_json(raw, "requirements.txt")
        self.assertEqual(scanned, 1)
        self.assertEqual(len(findings), 1)

        f = findings[0]
        self.assertEqual(f.title, "CVE-2026-25645 in requests@2.19.1")
        self.assertEqual(f.severity, Severity.MEDIUM)
        # All IDs retained
        self.assertIn("Canonical ID: CVE-2026-25645", f.evidence)
        self.assertIn("PYSEC-2026-2275", f.evidence)
        self.assertIn("GHSA-gc5v-m9x4-r6x2", f.evidence)
        # Both conflicting CVSS vectors retained and attributed to source advisories
        self.assertIn("PYSEC-2026-2275: CVSS_V3 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", f.evidence)
        self.assertIn("GHSA-gc5v-m9x4-r6x2: CVSS_V3 CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:H/A:N", f.evidence)
        # Release version separated from Git commit SHA
        self.assertIn("Fixed release version(s): 2.33.0", f.evidence)
        self.assertIn(f"Fixed commit(s): {_COMMIT_SHA}", f.evidence)
        self.assertIn("patched release version (2.33.0)", f.remediation)
        # Both reference URLs preserved
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2026-25645", f.evidence)
        self.assertIn("https://github.com/psf/requests/releases/tag/v2.33.0", f.evidence)

    def test_transitive_alias_chain_and_groups_alignment(self) -> None:
        vulns = [
            {"id": "ADV-A", "aliases": ["LINK-1"], "summary": "First advisory."},
            {"id": "ADV-B", "aliases": ["LINK-1", "CVE-2025-11111"], "summary": "Bridge advisory."},
            {"id": "ADV-C", "aliases": ["CVE-2025-11111"], "summary": "Third advisory."},
            {"id": "ADV-GRP-1", "aliases": [], "summary": "Grouped only by OSV groups[]."},
            {"id": "ADV-GRP-2", "aliases": [], "summary": "Grouped only by OSV groups[]."},
        ]
        raw = _osv_payload(
            [
                _pkg_block(
                    "demo",
                    "1.0.0",
                    "PyPI",
                    vulns,
                    groups=[{"ids": ["ADV-GRP-1", "ADV-GRP-2"], "max_severity": "7.2"}],
                )
            ]
        )
        findings, _ = _parse_osv_json(raw, "requirements.txt")
        self.assertEqual(len(findings), 2)
        by_title = {f.title: f for f in findings}
        chain = by_title["CVE-2025-11111 in demo@1.0.0"]
        self.assertIn("ADV-A, ADV-B, ADV-C", chain.evidence)
        grp = by_title["ADV-GRP-1 in demo@1.0.0"]
        self.assertEqual(grp.severity, Severity.HIGH)
        self.assertIn("ADV-GRP-1, ADV-GRP-2", grp.evidence)

    def test_highest_numeric_cvss_chosen_across_merged_advisories(self) -> None:
        vulns = [
            {"id": "PYSEC-2024-1", "aliases": ["CVE-2024-10001"], "severity": [{"type": "CVSS", "score": 5.3}]},
            {"id": "GHSA-aaaa-1111-2222", "aliases": ["CVE-2024-10001"], "severity": [{"type": "CVSS", "score": 8.8}]},
        ]
        findings, _ = _parse_osv_json(_osv_payload([_pkg_block("libx", "1.0.0", "PyPI", vulns)]), "requirements.txt")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertIn("CVSS 8.8", findings[0].evidence)

    def test_separate_versions_ecosystems_manifests_and_same_cvss_distinct_cves(self) -> None:
        v_same_cve_1 = {"id": "GHSA-1111-2222-3333", "aliases": ["CVE-2024-55555"], "severity": [{"type": "CVSS", "score": 7.5}]}
        v_same_cve_2 = {"id": "PYSEC-2024-555", "aliases": ["CVE-2024-55555"], "severity": [{"type": "CVSS", "score": 7.5}]}
        v_other_cve = {"id": "GHSA-9999-8888-7777", "aliases": ["CVE-2024-66666"], "severity": [{"type": "CVSS", "score": 7.5}]}

        # Different versions stay separate; different CVEs with identical CVSS stay separate
        raw = _osv_payload(
            [
                _pkg_block("requests", "2.19.1", "PyPI", [v_same_cve_1, v_other_cve]),
                _pkg_block("requests", "2.20.0", "PyPI", [v_same_cve_2]),
                _pkg_block("requests", "2.19.1", "npm", [v_same_cve_1]),
            ]
        )
        findings_req, _ = _parse_osv_json(raw, "requirements.txt")
        self.assertEqual(len(findings_req), 4)

        # Different manifest produces distinct affected_component & fingerprint
        findings_lock, _ = _parse_osv_json(
            _osv_payload([_pkg_block("requests", "2.19.1", "PyPI", [v_same_cve_1])]),
            "poetry.lock",
        )
        self.assertEqual(len(findings_lock), 1)
        fp_req = compute_sca_canonical_fingerprint(
            assessment_id="asm_1",
            canonical_id="CVE-2024-55555",
            ecosystem="PyPI",
            package_name="requests",
            package_version="2.19.1",
            manifest_name="requirements.txt",
        )
        fp_lock = compute_sca_canonical_fingerprint(
            assessment_id="asm_1",
            canonical_id="CVE-2024-55555",
            ecosystem="PyPI",
            package_name="requests",
            package_version="2.19.1",
            manifest_name="poetry.lock",
        )
        self.assertNotEqual(fp_req, fp_lock)

    def test_ghsa_only_pysec_only_and_commit_only_remediation(self) -> None:
        raw = _osv_payload(
            [
                _pkg_block(
                    "pkg-a",
                    "1.0.0",
                    "npm",
                    [
                        {
                            "id": "GHSA-only-0001-abcd",
                            "aliases": [],
                            "summary": "GHSA-only issue.",
                            "affected": [
                                {
                                    "package": {"name": "pkg-a", "ecosystem": "npm"},
                                    "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": _COMMIT_SHA}]}],
                                }
                            ],
                        }
                    ],
                ),
                _pkg_block(
                    "pkg-b",
                    "2.0.0",
                    "PyPI",
                    [{"id": "PYSEC-2025-999", "aliases": [], "summary": "PYSEC-only issue."}],
                ),
            ]
        )
        findings, _ = _parse_osv_json(raw, "requirements.txt")
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].title, "GHSA-only-0001-abcd in pkg-a@1.0.0")
        self.assertNotIn("CVE-", findings[0].title)
        self.assertIn("No patched release version was listed", findings[0].remediation)
        self.assertIn(_COMMIT_SHA, findings[0].remediation)

        self.assertEqual(findings[1].title, "PYSEC-2025-999 in pkg-b@2.0.0")
        self.assertNotIn("CVE-", findings[1].title)

    def test_fingerprint_stability_and_non_sca_unchanged(self) -> None:
        raw = _osv_payload(
            [
                _pkg_block(
                    "requests",
                    "2.19.1",
                    "PyPI",
                    [
                        {"id": "PYSEC-2023-74", "aliases": ["CVE-2023-32681", "GHSA-j8r2-6x86-q33q"]},
                        {"id": "GHSA-j8r2-6x86-q33q", "aliases": ["CVE-2023-32681"]},
                    ],
                )
            ]
        )
        f1, _ = _parse_osv_json(raw, "requirements.txt")
        f2, _ = _parse_osv_json(raw, "requirements.txt")
        d1, _ = normalize_and_deduplicate_findings(assessment_id="asm_x", findings=f1, owner_user_id="u1")
        d2, _ = normalize_and_deduplicate_findings(assessment_id="asm_x", findings=f2, owner_user_id="u1")
        self.assertEqual(d1[0]["fingerprint"], d2[0]["fingerprint"])

        # Canonical helper is strictly invariant to order/case.
        self.assertEqual(
            compute_sca_canonical_fingerprint(
                assessment_id="asm_x",
                canonical_id="CVE-2023-32681",
                ecosystem="PyPI",
                package_name="Requests",
                package_version="2.19.1",
                manifest_name="requirements.txt",
            ),
            compute_sca_canonical_fingerprint(
                assessment_id="asm_x",
                canonical_id="cve-2023-32681",
                ecosystem="pypi",
                package_name="requests",
                package_version="2.19.1",
                manifest_name="requirements.txt",
            ),
        )

        # Non-SCA fingerprint behavior remains evidence-sensitive.
        fp_a = compute_finding_fingerprint(
            assessment_id="asm_sast",
            source=ScannerSource.SEMGREP.value,
            title="Eval Exec in app.py:10",
            affected_component="app.py:10",
            evidence_hint="Rule ID: rule-a",
        )
        fp_b = compute_finding_fingerprint(
            assessment_id="asm_sast",
            source=ScannerSource.SEMGREP.value,
            title="Eval Exec in app.py:10",
            affected_component="app.py:10",
            evidence_hint="Rule ID: rule-b",
        )
        self.assertNotEqual(fp_a, fp_b)


if __name__ == "__main__":
    unittest.main()
