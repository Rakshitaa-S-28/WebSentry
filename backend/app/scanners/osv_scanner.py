"""OSV-Scanner v2.8.x adapter for Software Composition Analysis (SCA).

Security & privacy design:
- Uses ``run_safe_subprocess`` (``shell=False``, minimal sanitized ``env``,
  strict timeout, stdout/stderr byte caps, and mid-run cancellation).
- Stages ONLY the verified single dependency manifest inside a short-lived
  temporary directory under its sanitized canonical filename (e.g.,
  ``requirements.txt`` or ``package-lock.json``) and deletes it in ``finally``.
- Never uses ``fix`` or ``--call-analysis`` (which can execute build scripts).
- Always passes ``--no-resolve`` so OSV-Scanner does not query package
  registries or resolve unpinned manifests dynamically.
- Never installs or modifies scanned dependencies.
- Never silently falls back to offline mode if the OSV vulnerability service
  cannot be reached — surfaces network failures clearly.

Note on external network communication:
When running normally, OSV-Scanner sends ONLY dependency identifiers and
versions from the uploaded manifest/lockfile to the external OSV vulnerability
API (https://osv.dev) to match known advisories. Uploaded source code and
unrelated project directories are never transmitted.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from app.config.settings import Settings, settings as default_settings
from app.models.enums import AssessmentType, InputType, ScannerSource, Severity
from app.scanners.base import BaseScanner, ScannerInput, ScannerResult
from app.schemas.finding import FindingCreateSchema
from app.utils.file_validation import sanitize_display_filename
from app.utils.secret_redaction import truncate_safe
from app.utils.subprocess_runner import (
    SubprocessCancelledError,
    SubprocessExecutionError,
    SubprocessTimeoutError,
    run_safe_subprocess,
)

_MAX_MANIFEST_BYTES = 5 * 1024 * 1024  # 5 MB
_GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_MAX_MERGED_REFERENCES = 12
_DB_SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MODERATE": 2,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Canonical filenames confirmed supported by OSV-Scanner v2.8.1 lockfile scanning.
SUPPORTED_DEPENDENCY_FILES: dict[str, str] = {
    "package-lock.json": "package-lock.json",
    "yarn.lock": "yarn.lock",
    "pnpm-lock.yaml": "pnpm-lock.yaml",
    "requirements.txt": "requirements.txt",
    "poetry.lock": "poetry.lock",
    "pipfile.lock": "Pipfile.lock",
    "uv.lock": "uv.lock",
    "go.mod": "go.mod",
    "cargo.lock": "Cargo.lock",
    "composer.lock": "composer.lock",
}


def resolve_osv_executable(configured_bin: str = "osv-scanner") -> str | None:
    """Resolve the OSV-Scanner executable path safely across PATH and WinGet."""
    candidate = (configured_bin or "osv-scanner").strip()
    if not candidate:
        return None

    explicit = Path(candidate)
    if explicit.is_file():
        return str(explicit)

    found = shutil.which(candidate)
    if found:
        return found

    # Fallback for Windows WinGet installs when current process PATH predates install.
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        winget_link = Path(local_app_data) / "Microsoft" / "WinGet" / "Links" / "osv-scanner.exe"
        if winget_link.is_file():
            return str(winget_link)
        packages_dir = Path(local_app_data) / "Microsoft" / "WinGet" / "Packages"
        if packages_dir.is_dir():
            for pkg_dir in sorted(packages_dir.glob("Google.OSVScanner*")):
                exe_path = pkg_dir / "osv-scanner.exe"
                if exe_path.is_file():
                    return str(exe_path)
    return None


def _map_numeric_cvss(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFORMATIONAL


def compute_sca_canonical_fingerprint(
    *,
    assessment_id: str,
    canonical_id: str,
    ecosystem: str,
    package_name: str,
    package_version: str,
    manifest_name: str,
) -> str:
    """Compute a deterministic SCA fingerprint independent of advisory aliases."""
    canonical = "|".join(
        [
            assessment_id.strip(),
            ScannerSource.OSV_SCANNER.value.lower(),
            canonical_id.strip().lower(),
            ecosystem.strip().lower(),
            package_name.strip().lower(),
            package_version.strip().lower(),
            manifest_name.strip().lower(),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class _UnionFind:
    """Small deterministic disjoint-set structure for transitive alias grouping."""

    def __init__(self, size: int) -> None:
        self._parent = list(range(size))

    def find(self, x: int) -> int:
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]
            x = self._parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if ra < rb:
            self._parent[rb] = ra
        else:
            self._parent[ra] = rb


def _extract_cvss_data(
    vuln: dict[str, Any],
    vuln_id: str,
) -> tuple[list[float], list[str], str]:
    """Extract literal numeric scores, attributed CVSS vectors, and db severity."""
    numeric_scores: list[float] = []
    attributed_vectors: list[str] = []
    sev_entries = vuln.get("severity")
    if isinstance(sev_entries, list):
        for entry in sev_entries:
            if not isinstance(entry, dict):
                continue
            raw_score = entry.get("score")
            if isinstance(raw_score, (int, float)):
                numeric_scores.append(float(raw_score))
            elif isinstance(raw_score, str):
                raw_s = raw_score.strip()
                try:
                    numeric_scores.append(float(raw_s))
                except ValueError:
                    if raw_s:
                        sev_type = str(entry.get("type", "CVSS")).strip()
                        attributed_vectors.append(f"{vuln_id}: {sev_type} {raw_s}")

    db_spec = vuln.get("database_specific")
    db_sev = (
        str(db_spec.get("severity", "")).strip().upper()
        if isinstance(db_spec, dict)
        else ""
    )
    return numeric_scores, attributed_vectors, db_sev


def _resolve_group_severity(
    group_vulns: list[tuple[str, dict[str, Any]]],
    group_max_scores: list[str],
) -> tuple[Severity, str, list[str]]:
    """Consolidate severity conservatively across merged advisories.

    Uses the highest verified numeric CVSS score when present, preserves all
    distinct attributed CVSS vectors, and never fabricates missing scores.
    """
    numeric_candidates: list[float] = []
    for raw_max in group_max_scores:
        try:
            numeric_candidates.append(float(raw_max))
        except (TypeError, ValueError):
            pass

    all_vectors: list[str] = []
    seen_vectors: set[str] = set()
    best_db_sev = ""
    best_db_rank = 0

    for vuln_id, vuln in group_vulns:
        scores, vectors, db_sev = _extract_cvss_data(vuln, vuln_id)
        numeric_candidates.extend(scores)
        for vec in vectors:
            if vec not in seen_vectors:
                seen_vectors.add(vec)
                all_vectors.append(vec)
        rank = _DB_SEVERITY_RANK.get(db_sev, 0)
        if rank > best_db_rank:
            best_db_rank = rank
            best_db_sev = db_sev

    valid_scores = [s for s in numeric_candidates if 0.0 <= s <= 10.0]
    if valid_scores:
        best = max(valid_scores)
        label = f"CVSS {best:.1f}"
        if all_vectors:
            label = f"{label} ({all_vectors[0]})"
        return _map_numeric_cvss(best), label, all_vectors

    if best_db_sev == "CRITICAL":
        return Severity.CRITICAL, "Advisory: CRITICAL", all_vectors
    if best_db_sev == "HIGH":
        return Severity.HIGH, "Advisory: HIGH", all_vectors
    if best_db_sev in {"MODERATE", "MEDIUM"}:
        return Severity.MEDIUM, f"Advisory: {best_db_sev}", all_vectors
    if best_db_sev == "LOW":
        return Severity.LOW, "Advisory: LOW", all_vectors

    if all_vectors:
        return Severity.INFORMATIONAL, f"Unknown numeric score ({all_vectors[0]})", all_vectors
    return Severity.INFORMATIONAL, "Unknown (no CVSS score or advisory severity provided)", all_vectors


def _extract_fixed_and_ranges(
    vuln: dict[str, Any],
    pkg_name: str,
    ecosystem: str,
) -> tuple[list[str], list[str], list[str]]:
    """Return ``(fixed_release_versions, fixed_commit_shas, range_summaries)``."""
    fixed_releases: list[str] = []
    fixed_commits: list[str] = []
    range_summaries: list[str] = []
    affected_list = vuln.get("affected")
    if not isinstance(affected_list, list):
        return fixed_releases, fixed_commits, range_summaries

    for aff in affected_list:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
        aff_name = str(pkg.get("name", "")).strip().lower()
        aff_eco = str(pkg.get("ecosystem", "")).strip().lower()
        if aff_name and pkg_name and aff_name != pkg_name.lower():
            continue
        if aff_eco and ecosystem and aff_eco != ecosystem.lower():
            continue

        ranges = aff.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            range_type = str(rng.get("type", "")).strip().upper()
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            introduced = None
            fixed = None
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                if "introduced" in ev:
                    introduced = str(ev["introduced"]).strip()
                if "fixed" in ev:
                    fixed = str(ev["fixed"]).strip()
                    if range_type == "GIT" or _GIT_COMMIT_RE.match(fixed):
                        if fixed not in fixed_commits:
                            fixed_commits.append(fixed)
                    elif fixed not in fixed_releases:
                        fixed_releases.append(fixed)
            if introduced or fixed:
                tag = "git" if range_type == "GIT" else (range_type.lower() or "range")
                summary = f"{tag}: introduced={introduced or '?'}, fixed={fixed or 'none'}"
                if summary not in range_summaries:
                    range_summaries.append(summary)
    return fixed_releases, fixed_commits, range_summaries


def _extract_reference_urls(group_vulns: list[tuple[str, dict[str, Any]]]) -> list[str]:
    """Merge and deduplicate advisory reference URLs across all group members."""
    urls: list[str] = []
    seen: set[str] = set()

    def add_url(candidate: str) -> None:
        cleaned = candidate.strip()
        if cleaned and cleaned.startswith(("https://", "http://")) and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)

    for preferred in ("ADVISORY", "FIX", "WEB"):
        for _vid, vuln in group_vulns:
            refs = vuln.get("references")
            if not isinstance(refs, list):
                continue
            for ref in refs:
                if (
                    isinstance(ref, dict)
                    and str(ref.get("type", "")).upper() == preferred
                    and isinstance(ref.get("url"), str)
                ):
                    add_url(ref["url"])

    for _vid, vuln in group_vulns:
        refs = vuln.get("references")
        if isinstance(refs, list):
            for ref in refs:
                if isinstance(ref, dict) and isinstance(ref.get("url"), str):
                    add_url(ref["url"])

    if not urls:
        for vid, _vuln in group_vulns:
            if vid and vid != "UNKNOWN-ID":
                add_url(f"https://osv.dev/vulnerability/{vid}")

    return urls[:_MAX_MERGED_REFERENCES]


def _parse_osv_json(
    stdout_text: str,
    manifest_name: str,
) -> tuple[list[FindingCreateSchema], int]:
    """Parse OSV-Scanner JSON and consolidate alias-equivalent advisories.

    Grouping is performed strictly within each ``(ecosystem, package, version, manifest)``
    tuple using union-find across advisory ``id``, ``aliases[]``, and OSV ``groups[].ids``.
    """
    try:
        payload = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError("OSV-Scanner returned invalid JSON output.") from exc

    if not isinstance(payload, dict):
        raise RuntimeError("OSV-Scanner JSON output must be an object.")

    results = payload.get("results")
    if results is None:
        return [], 0
    if not isinstance(results, list):
        raise RuntimeError("OSV-Scanner JSON 'results' field must be a list.")

    findings: list[FindingCreateSchema] = []
    packages_scanned = 0

    for result in results:
        if not isinstance(result, dict):
            continue
        packages = result.get("packages")
        if not isinstance(packages, list):
            continue

        for pkg_entry in packages:
            if not isinstance(pkg_entry, dict):
                continue
            packages_scanned += 1
            pkg_info = pkg_entry.get("package") if isinstance(pkg_entry.get("package"), dict) else {}
            pkg_name = str(pkg_info.get("name", "unknown-package")).strip()
            pkg_version = str(pkg_info.get("version", "unknown")).strip()
            ecosystem = str(pkg_info.get("ecosystem", "unknown")).strip()

            vulns_raw = pkg_entry.get("vulnerabilities")
            if not isinstance(vulns_raw, list):
                continue
            vulns: list[tuple[str, dict[str, Any]]] = [
                (str(v.get("id", "UNKNOWN-ID")).strip() or "UNKNOWN-ID", v)
                for v in vulns_raw
                if isinstance(v, dict)
            ]
            if not vulns:
                continue

            # Build transitive equivalence groups per (ecosystem, pkg_name, pkg_version, manifest).
            uf = _UnionFind(len(vulns))
            id_to_index: dict[str, int] = {}
            for idx, (vuln_id, vuln) in enumerate(vulns):
                identifiers = [vuln_id]
                aliases_raw = vuln.get("aliases")
                if isinstance(aliases_raw, list):
                    for alias in aliases_raw:
                        alias_s = str(alias).strip()
                        if alias_s:
                            identifiers.append(alias_s)
                for ident in identifiers:
                    prev = id_to_index.get(ident)
                    if prev is None:
                        id_to_index[ident] = idx
                    else:
                        uf.union(prev, idx)

            # Incorporate OSV `groups[]` ID groupings and retain all max_severity values.
            group_max_by_root: dict[int, list[str]] = {}
            groups = pkg_entry.get("groups")
            if isinstance(groups, list):
                for grp in groups:
                    if not isinstance(grp, dict):
                        continue
                    grp_ids = [
                        str(gid).strip()
                        for gid in (grp.get("ids") or [])
                        if isinstance(gid, str) and str(gid).strip()
                    ]
                    matched_indices = [
                        id_to_index[gid] for gid in grp_ids if gid in id_to_index
                    ]
                    for other_idx in matched_indices[1:]:
                        uf.union(matched_indices[0], other_idx)

                for grp in groups:
                    if not isinstance(grp, dict):
                        continue
                    max_sev = str(grp.get("max_severity", "")).strip()
                    if not max_sev:
                        continue
                    for gid in grp.get("ids") or []:
                        if isinstance(gid, str) and gid.strip() in id_to_index:
                            root = uf.find(id_to_index[gid.strip()])
                            group_max_by_root.setdefault(root, []).append(max_sev)
                            break

            components: dict[int, list[tuple[str, dict[str, Any]]]] = {}
            for idx, entry in enumerate(vulns):
                components.setdefault(uf.find(idx), []).append(entry)

            for root in sorted(components.keys()):
                group_vulns = components[root]
                all_ids: set[str] = set()
                advisory_ids: list[str] = []
                for vuln_id, vuln in group_vulns:
                    if vuln_id:
                        all_ids.add(vuln_id)
                        if vuln_id not in advisory_ids:
                            advisory_ids.append(vuln_id)
                    aliases_raw = vuln.get("aliases")
                    if isinstance(aliases_raw, list):
                        for alias in aliases_raw:
                            alias_s = str(alias).strip()
                            if alias_s:
                                all_ids.add(alias_s)

                advisory_ids.sort()
                cves = sorted(i for i in all_ids if i.startswith("CVE-"))
                ghsas = sorted(i for i in all_ids if i.startswith("GHSA-"))
                pysecs = sorted(i for i in all_ids if i.startswith("PYSEC-"))

                canonical_id = (
                    cves[0]
                    if cves
                    else (
                        ghsas[0]
                        if ghsas
                        else (pysecs[0] if pysecs else advisory_ids[0])
                    )
                )

                severity, sev_label, all_vectors = _resolve_group_severity(
                    group_vulns,
                    group_max_by_root.get(root, []),
                )

                fixed_releases: list[str] = []
                fixed_commits: list[str] = []
                range_summaries: list[str] = []
                summaries: list[str] = []
                details_list: list[str] = []
                for _vid, vuln in group_vulns:
                    rels, commits, ranges = _extract_fixed_and_ranges(
                        vuln, pkg_name, ecosystem
                    )
                    for r in rels:
                        if r not in fixed_releases:
                            fixed_releases.append(r)
                    for c in commits:
                        if c not in fixed_commits:
                            fixed_commits.append(c)
                    for rng in ranges:
                        if rng not in range_summaries:
                            range_summaries.append(rng)
                    s_txt = str(vuln.get("summary") or "").strip()
                    if s_txt and s_txt not in summaries:
                        summaries.append(s_txt)
                    d_txt = str(vuln.get("details") or "").strip()
                    if d_txt and d_txt not in details_list:
                        details_list.append(d_txt)

                ref_urls = _extract_reference_urls(group_vulns)
                title = f"{canonical_id} in {pkg_name}@{pkg_version}"

                primary_summary = (
                    summaries[0]
                    if summaries
                    else (
                        f"Known vulnerability {canonical_id} affects {pkg_name} "
                        f"({ecosystem}) version {pkg_version}."
                    )
                )
                desc_parts = [
                    primary_summary,
                    f"Canonical ID: {canonical_id}.",
                    f"Advisory ID(s): {', '.join(advisory_ids)}.",
                    f"Severity source: {sev_label}.",
                ]
                if cves:
                    desc_parts.append(f"CVE(s): {', '.join(cves)}.")
                if ghsas:
                    desc_parts.append(f"GHSA(s): {', '.join(ghsas)}.")
                if pysecs:
                    desc_parts.append(f"PYSEC(s): {', '.join(pysecs)}.")
                if details_list:
                    desc_parts.append(details_list[0][:1200])

                evidence_lines = [
                    f"Canonical ID: {canonical_id}",
                    f"Manifest: {manifest_name}",
                    f"Package: {ecosystem}:{pkg_name}@{pkg_version}",
                    f"Advisory ID(s): {', '.join(advisory_ids)}",
                    f"Severity: {sev_label}",
                ]
                if len(all_vectors) > 1 or (all_vectors and all_vectors[0] not in sev_label):
                    evidence_lines.append("CVSS vectors:")
                    for vec in all_vectors:
                        evidence_lines.append(f"  - {vec}")
                if cves:
                    evidence_lines.append(f"CVE: {', '.join(cves)}")
                if ghsas:
                    evidence_lines.append(f"GHSA: {', '.join(ghsas)}")
                if pysecs:
                    evidence_lines.append(f"PYSEC: {', '.join(pysecs)}")
                if range_summaries:
                    evidence_lines.append(f"Affected ranges: {'; '.join(range_summaries[:6])}")
                if fixed_releases:
                    evidence_lines.append(f"Fixed release version(s): {', '.join(fixed_releases)}")
                if fixed_commits:
                    evidence_lines.append(f"Fixed commit(s): {', '.join(fixed_commits)}")
                for url in ref_urls:
                    evidence_lines.append(f"Reference: {url}")

                if fixed_releases:
                    remediation = (
                        f"Upgrade {pkg_name} ({ecosystem}) from {pkg_version} to a patched "
                        f"release version ({', '.join(fixed_releases)}) and re-run dependency analysis."
                    )
                    if fixed_commits:
                        remediation += (
                            f" Upstream commit fix(es) also referenced: {', '.join(fixed_commits)}."
                        )
                elif fixed_commits:
                    remediation = (
                        f"No patched release version was listed for {canonical_id} in "
                        f"{pkg_name}@{pkg_version}; upstream commit fix(es) were referenced "
                        f"({', '.join(fixed_commits)}). Check the advisory for a published release."
                    )
                else:
                    remediation = (
                        f"No fixed version was listed for {canonical_id} in {pkg_name}@{pkg_version}. "
                        "Review the advisory for mitigations or evaluate alternative packages."
                    )

                findings.append(
                    FindingCreateSchema(
                        title=truncate_safe(title, 200),
                        severity=severity,
                        category="Vulnerable Dependency (SCA)",
                        description=truncate_safe(" ".join(desc_parts), 4000),
                        source=ScannerSource.OSV_SCANNER,
                        affected_component=truncate_safe(
                            f"{ecosystem}:{pkg_name}@{pkg_version} ({manifest_name})", 512
                        ),
                        evidence=truncate_safe("\n".join(evidence_lines), 4000),
                        remediation=truncate_safe(remediation, 4000),
                    )
                )

    return findings, packages_scanned


class OSVScanner(BaseScanner):
    """Software Composition Analysis adapter backed by Google OSV-Scanner v2.8.x."""

    def __init__(self, app_settings: Settings = default_settings) -> None:
        self._settings = app_settings

    @property
    def module_name(self) -> str:
        return "OSV-Scanner"

    @property
    def source(self) -> ScannerSource:
        return ScannerSource.OSV_SCANNER

    @property
    def assessment_type(self) -> AssessmentType:
        return AssessmentType.SCA

    @property
    def supported_input_types(self) -> frozenset[InputType]:
        return frozenset({InputType.DEPENDENCY_FILE})

    def executable_path(self) -> str | None:
        return resolve_osv_executable(self._settings.osv_scanner_bin)

    def is_available(self) -> bool:
        return self.executable_path() is not None

    def get_version(self) -> str | None:
        exe = self.executable_path()
        if not exe:
            return None
        try:
            res = run_safe_subprocess([exe, "--version"], timeout_seconds=5.0)
        except SubprocessExecutionError:
            return None
        if res.returncode != 0:
            return None
        first_line = (res.stdout or res.stderr).splitlines()
        return first_line[0].strip() if first_line else None

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        exe = self.executable_path()
        if not exe:
            raise RuntimeError("OSV-Scanner executable is not installed or not found on this host.")

        opt_primary = scan_input.options.get("primary_path")
        source_path = (
            Path(opt_primary)
            if isinstance(opt_primary, str) and opt_primary.strip()
            else Path(scan_input.input_reference)
        )
        if not source_path.exists() or not source_path.is_file():
            raise ValueError("Uploaded dependency manifest could not be located.")

        size = source_path.stat().st_size
        if size == 0:
            raise ValueError("Uploaded dependency manifest is empty.")
        if size > _MAX_MANIFEST_BYTES:
            raise ValueError("Uploaded dependency manifest exceeds maximum size limit (5 MB).")

        raw_display = scan_input.options.get("display_name")
        display_name = sanitize_display_filename(
            raw_display if isinstance(raw_display, str) and raw_display.strip() else source_path.name
        )
        canonical_name = SUPPORTED_DEPENDENCY_FILES.get(display_name.lower())
        if canonical_name is None:
            supported_list = ", ".join(sorted(SUPPORTED_DEPENDENCY_FILES.values()))
            raise ValueError(
                f"Dependency file '{display_name}' is not supported by OSV-Scanner offline-resolve "
                f"lockfile scanning. Supported formats: {supported_list}."
            )

        cancel_check = scan_input.options.get("cancel_check")
        cancel_fn = cancel_check if callable(cancel_check) else None
        max_output_bytes = int(
            scan_input.options.get("max_output_bytes", self._settings.scanner_max_output_bytes)
        )

        # Stage ONLY the verified single manifest under its canonical filename so
        # OSV-Scanner identifies the ecosystem accurately without reading sibling files.
        with tempfile.TemporaryDirectory(prefix="websentry_osv_") as tmp_dir:
            staged_file = Path(tmp_dir) / canonical_name
            shutil.copyfile(source_path, staged_file)

            cmd = [
                exe,
                "scan",
                "source",
                "--lockfile",
                str(staged_file),
                "--format",
                "json",
                "--no-resolve",
            ]
            try:
                proc_result = run_safe_subprocess(
                    cmd,
                    timeout_seconds=float(scan_input.timeout_seconds),
                    max_output_bytes=max_output_bytes,
                    cwd=tmp_dir,
                    cancel_check=cancel_fn,
                )
            except (SubprocessCancelledError, SubprocessTimeoutError):
                raise
            except SubprocessExecutionError as exc:
                raise RuntimeError(truncate_safe(str(exc), 400)) from exc

            # Exit code 0 = no vulnerabilities found.
            # Exit code 1 = vulnerabilities found (stdout contains JSON results).
            # Other exit codes (or exit 1 with non-JSON stdout) = genuine CLI/network error.
            stdout = (proc_result.stdout or "").strip()
            stderr = (proc_result.stderr or "").strip()

            if proc_result.returncode not in (0, 1):
                detail = _classify_cli_error(stderr or stdout, proc_result.returncode)
                raise RuntimeError(detail)

            if not stdout:
                if proc_result.returncode == 0:
                    return ScannerResult(
                        source=self.source,
                        findings=[],
                        raw_summary={"manifest": canonical_name, "packages_scanned": 0},
                        logs=[f"OSV-Scanner completed on '{canonical_name}' with 0 vulnerabilities."],
                    )
                raise RuntimeError(
                    _classify_cli_error(stderr or "Empty output", proc_result.returncode)
                )

            try:
                findings, packages_scanned = _parse_osv_json(stdout, canonical_name)
            except RuntimeError:
                if proc_result.returncode == 1:
                    raise RuntimeError(
                        _classify_cli_error(stderr or stdout, proc_result.returncode)
                    )
                raise

        return ScannerResult(
            source=self.source,
            findings=findings,
            raw_summary={
                "manifest": canonical_name,
                "packages_scanned": packages_scanned,
                "findings_emitted": len(findings),
                "returncode": proc_result.returncode,
                "duration_ms": proc_result.duration_ms,
                "external_lookup": "osv.dev (dependency names and versions only; --no-resolve)",
            },
            logs=[
                f"OSV-Scanner queried OSV advisories for '{canonical_name}' ({packages_scanned} package(s) reported, --no-resolve).",
                f"Generated {len(findings)} raw SCA finding(s) prior to deduplication.",
            ],
        )


def _classify_cli_error(raw_message: str, returncode: int) -> str:
    lowered = raw_message.lower()
    if any(
        hint in lowered
        for hint in (
            "no such host",
            "dial tcp",
            "connection refused",
            "timeout",
            "tls",
            "certificate",
            "network is unreachable",
            "i/o timeout",
            "osv.dev",
            "api.osv.dev",
        )
    ):
        return (
            "OSV-Scanner could not reach the external OSV vulnerability service "
            "(network/DNS/TLS error). No offline fallback was used."
        )
    if returncode == 128:
        return "OSV-Scanner found no supported dependency packages to scan in the uploaded file."
    cleaned = truncate_safe(raw_message.replace("\n", " "), 260)
    return f"OSV-Scanner failed with exit code {returncode}: {cleaned}"
