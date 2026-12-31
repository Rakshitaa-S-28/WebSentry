"""Semgrep Community Edition adapter for Static Application Security Testing (SAST).

Security & privacy design:
- Never executes uploaded source code, build scripts, or installers.
- Never uses ``semgrep login``, account tokens, ``--autofix``,
  ``--allow-local-builds``, ``--allow-untrusted-validators``, or ``--config auto``.
- Defaults to WebSentry's deterministic offline rule pack
  (``backend/app/scanners/rules/websentry_security.yaml``) with
  ``--metrics=off`` and ``--disable-version-check``.
- Stages ONLY the validated source artifact inside a short-lived temporary
  directory (skipping symlinks and escaping paths) and removes it in ``finally``.
- Invokes ``run_safe_subprocess`` with ``shell=False``, minimal sanitized ``env``
  (plus ``PYTHONUTF8=1``), timeout, output caps, and cancellation checks.
- Does NOT persist raw source-code excerpts (``extra.lines``) that could contain
  credentials; reports relative artifact path and line/column locations only.
"""

from __future__ import annotations

import json
import os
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

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules" / "websentry_security.yaml"
_MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024  # 25 MB
_MAX_STAGED_TOTAL_BYTES = 50 * 1024 * 1024  # 50 MB
_MAX_STAGED_FILES = 500

# Languages/extensions from INPUT_UPLOAD_RULES[SOURCE_CODE] with Semgrep support.
# Note: `.css` is excluded because Semgrep CE does not run security AST rules on CSS.
SUPPORTED_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".php",
        ".rb", ".cs", ".c", ".cpp", ".h", ".html", ".sql",
    }
)


def resolve_semgrep_executable(configured_bin: str = "semgrep") -> str | None:
    """Resolve Semgrep CE executable safely via configured path, PATH, or isolated venv."""
    candidate = (configured_bin or "semgrep").strip()
    if not candidate:
        return None

    explicit = Path(candidate)
    if explicit.is_file():
        return str(explicit)

    found = shutil.which(candidate)
    if found:
        return found

    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        venv_exe = (
            Path(local_app_data) / "WebSentry" / "semgrep-venv" / "Scripts" / "semgrep.exe"
        )
        if venv_exe.is_file():
            return str(venv_exe)
    return None


_ACRONYMS = frozenset(
    {
        "API", "CORS", "CSRF", "DOM", "HTML", "HTTP", "HTTPS", "IDOR",
        "JS", "JWT", "MD5", "RCE", "SHA1", "SQL", "SSL", "SSRF", "TLS",
        "URL", "XML", "XSS", "XXE",
    }
)


def _clean_rule_id(raw_rule_id: str) -> str:
    """Strip local filesystem path prefixes Semgrep prepends to custom YAML rules."""
    cleaned = raw_rule_id.strip() or "unknown-rule"
    marker = ".scanners.rules."
    idx = cleaned.find(marker)
    if idx != -1:
        return cleaned[idx + len(marker):]
    if len(cleaned) >= 2 and cleaned[0].isalpha() and cleaned[1] == ".":
        # Generic Windows drive-letter path prefix (e.g., C.Users...rules.rule-name)
        parts = [p for p in cleaned.split(".") if p]
        if len(parts) > 2:
            return ".".join(parts[-2:])
    return cleaned


def _format_rule_title(clean_rule_id: str) -> str:
    """Convert a rule ID slug into a concise human-readable finding title."""
    slug = clean_rule_id.split(".")[-1].replace("_", "-").strip("-")
    if not slug:
        return clean_rule_id
    words: list[str] = []
    for raw_word in slug.split("-"):
        if not raw_word:
            continue
        upper = raw_word.upper()
        if upper in _ACRONYMS:
            words.append(upper)
        else:
            words.append(raw_word.capitalize())
    return " ".join(words) or clean_rule_id


def _as_string_list(value: Any) -> list[str]:
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def _map_semgrep_severity(
    raw_severity: Any,
    metadata: dict[str, Any],
) -> tuple[Severity, str]:
    """Map Semgrep severity conservatively without fabricating risk levels."""
    sev = str(raw_severity or "").strip().upper()
    if sev == "ERROR":
        impact = str(metadata.get("impact", "")).strip().upper()
        likelihood = str(metadata.get("likelihood", "")).strip().upper()
        if impact == "HIGH" and likelihood == "HIGH":
            return Severity.CRITICAL, "ERROR (impact=HIGH, likelihood=HIGH -> Critical)"
        return Severity.HIGH, "ERROR -> High"
    if sev == "WARNING":
        return Severity.MEDIUM, "WARNING -> Medium"
    if sev == "INFO":
        return Severity.LOW, "INFO -> Low"
    return Severity.INFORMATIONAL, "Unknown (no recognized severity reported)"


def _relative_display_path(raw_path: str, stage_root: Path, fallback_name: str) -> str:
    """Convert any absolute Semgrep path into a safe artifact-relative path."""
    if not raw_path:
        return fallback_name
    try:
        candidate = Path(raw_path)
        if candidate.is_absolute():
            rel = candidate.resolve().relative_to(stage_root.resolve())
            return rel.as_posix()
        rel_str = raw_path.replace("\\", "/").lstrip("/")
        if ".." in rel_str.split("/"):
            return Path(rel_str).name or fallback_name
        return rel_str
    except ValueError:
        return Path(raw_path).name or fallback_name


def _stage_target(
    source_path: Path,
    *,
    is_archive: bool,
    display_name: str,
    stage_root: Path,
) -> tuple[Path, int]:
    """Copy strictly supported regular files into ``stage_root`` safely.

    Skips symlinks, escaping paths, and unsupported extensions.
    Returns ``(scan_target_path, staged_file_count)``.
    """
    resolved_root = stage_root.resolve()

    if is_archive and source_path.is_dir():
        base_dir = source_path.resolve()
        staged_count = 0
        total_bytes = 0
        for root, dirs, files in os.walk(base_dir, followlinks=False):
            root_path = Path(root)
            # Prune symlinked directories before traversing.
            dirs[:] = [d for d in dirs if not (root_path / d).is_symlink()]
            for fname in sorted(files):
                src_file = root_path / fname
                if src_file.is_symlink() or not src_file.is_file():
                    continue
                resolved_file = src_file.resolve()
                if not resolved_file.is_relative_to(base_dir):
                    continue
                if resolved_file.suffix.lower() not in SUPPORTED_SOURCE_EXTENSIONS:
                    continue
                staged_count += 1
                if staged_count > _MAX_STAGED_FILES:
                    raise ValueError(
                        f"Archive contains more than {_MAX_STAGED_FILES} scannable source files."
                    )
                file_size = resolved_file.stat().st_size
                total_bytes += file_size
                if total_bytes > _MAX_STAGED_TOTAL_BYTES:
                    raise ValueError("Total scannable source size exceeds 50 MB limit.")
                rel = resolved_file.relative_to(base_dir)
                dest_file = (resolved_root / rel).resolve()
                if not dest_file.is_relative_to(resolved_root):
                    continue
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(resolved_file, dest_file)

        if staged_count == 0:
            raise ValueError(
                "No Semgrep-supported source code files were found in the uploaded archive."
            )
        return stage_root, staged_count

    # Single source-code file upload
    if source_path.is_symlink() or not source_path.is_file():
        raise ValueError("Uploaded source-code artifact could not be located or is unsafe.")
    file_size = source_path.stat().st_size
    if file_size == 0:
        raise ValueError("Uploaded source-code file is empty.")
    if file_size > _MAX_SINGLE_FILE_BYTES:
        raise ValueError("Uploaded source-code file exceeds 25 MB limit.")
    safe_name = sanitize_display_filename(display_name)
    if Path(safe_name).suffix.lower() not in SUPPORTED_SOURCE_EXTENSIONS:
        raise ValueError(
            f"File '{safe_name}' is not a Semgrep-supported source-code language."
        )
    dest = (resolved_root / safe_name).resolve()
    if not dest.is_relative_to(resolved_root):
        raise ValueError("Unsafe staged destination path rejected.")
    shutil.copyfile(source_path, dest)
    return dest, 1


def _parse_semgrep_json(
    stdout_text: str,
    stage_root: Path,
    fallback_name: str,
    semgrep_version: str | None,
) -> tuple[list[FindingCreateSchema], list[str]]:
    """Parse Semgrep ``--json`` output without storing raw source excerpts."""
    try:
        payload = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Semgrep returned invalid JSON output.") from exc

    if not isinstance(payload, dict):
        raise RuntimeError("Semgrep JSON output must be an object.")

    results = payload.get("results")
    if results is None:
        return [], []
    if not isinstance(results, list):
        raise RuntimeError("Semgrep JSON 'results' field must be a list.")

    findings: list[FindingCreateSchema] = []
    engine_label = f"Semgrep {semgrep_version}" if semgrep_version else "Semgrep"
    if isinstance(payload.get("version"), str) and payload["version"].strip():
        engine_label = f"Semgrep {payload['version'].strip()}"

    for item in results:
        if not isinstance(item, dict):
            continue
        raw_rule_id = str(item.get("check_id", "unknown-rule")).strip()
        rule_id = _clean_rule_id(raw_rule_id)
        readable_rule = _format_rule_title(rule_id)
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}

        message = str(extra.get("message") or "").strip() or f"Matched rule {rule_id}."
        severity, sev_note = _map_semgrep_severity(extra.get("severity"), metadata)
        confidence = str(metadata.get("confidence", "")).strip()
        cwes = _as_string_list(metadata.get("cwe"))
        owasp_refs = _as_string_list(metadata.get("owasp"))
        remediation = str(metadata.get("remediation") or extra.get("fix") or "").strip()

        rel_path = _relative_display_path(
            str(item.get("path", "")), stage_root, fallback_name
        )
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        end = item.get("end") if isinstance(item.get("end"), dict) else {}
        start_line = start.get("line")
        start_col = start.get("col")
        end_line = end.get("line")
        end_col = end.get("col")

        location_part = rel_path
        if isinstance(start_line, int):
            location_part = f"{rel_path}:{start_line}"
            if isinstance(start_col, int):
                location_part = f"{location_part}:{start_col}"

        # Never persist `extra.lines` raw code snippets (may contain secrets!).
        evidence_lines = [
            f"Scanner: {engine_label}",
            f"Rule ID: {rule_id}",
            f"Severity mapping: {sev_note}",
            f"Location: {rel_path}",
        ]
        if isinstance(start_line, int):
            range_str = f"line {start_line}"
            if isinstance(start_col, int):
                range_str += f", col {start_col}"
            if isinstance(end_line, int):
                range_str += f" to line {end_line}"
                if isinstance(end_col, int):
                    range_str += f", col {end_col}"
            evidence_lines.append(f"Span: {range_str}")
        if confidence:
            evidence_lines.append(f"Confidence: {confidence}")
        if cwes:
            evidence_lines.append(f"CWE: {', '.join(cwes)}")
        if owasp_refs:
            evidence_lines.append(f"OWASP: {', '.join(owasp_refs)}")
        evidence_lines.append("Source excerpt omitted for secret-protection safety.")

        title = f"{readable_rule} in {location_part}"
        category = (
            str(metadata.get("category", "")).strip() or "Static Code Security (SAST)"
        )
        if cwes:
            category = cwes[0].split(":")[0].strip()

        findings.append(
            FindingCreateSchema(
                title=truncate_safe(title, 200),
                severity=severity,
                category=truncate_safe(category, 120),
                description=truncate_safe(message, 4000),
                source=ScannerSource.SEMGREP,
                affected_component=truncate_safe(location_part, 512),
                evidence=truncate_safe("\n".join(evidence_lines), 4000),
                remediation=truncate_safe(remediation, 4000),
            )
        )

    errors_out: list[str] = []
    raw_errors = payload.get("errors")
    if isinstance(raw_errors, list):
        for err in raw_errors[:5]:
            if isinstance(err, dict):
                errors_out.append(truncate_safe(str(err.get("message", "")), 200))
    return findings, errors_out


class SemgrepScanner(BaseScanner):
    """Static Application Security Testing adapter backed by Semgrep CE."""

    def __init__(self, app_settings: Settings = default_settings) -> None:
        self._settings = app_settings
        self._cached_version: str | None = None

    @property
    def module_name(self) -> str:
        return "Semgrep"

    @property
    def source(self) -> ScannerSource:
        return ScannerSource.SEMGREP

    @property
    def assessment_type(self) -> AssessmentType:
        return AssessmentType.SAST

    @property
    def supported_input_types(self) -> frozenset[InputType]:
        return frozenset({InputType.SOURCE_CODE})

    def executable_path(self) -> str | None:
        return resolve_semgrep_executable(self._settings.semgrep_bin)

    def rules_config_path(self) -> str:
        configured = (self._settings.semgrep_config or "").strip()
        return configured if configured else str(DEFAULT_RULES_PATH)

    def is_available(self) -> bool:
        exe = self.executable_path()
        if not exe:
            return False
        config = self.rules_config_path()
        if not config.startswith("p/") and not Path(config).is_file():
            return False
        return True

    def get_version(self) -> str | None:
        if self._cached_version:
            return self._cached_version
        exe = self.executable_path()
        if not exe:
            return None
        try:
            res = run_safe_subprocess(
                [exe, "--version"],
                timeout_seconds=10.0,
                extra_env={
                    "SEMGREP_SEND_METRICS": "off",
                    "SEMGREP_ENABLE_VERSION_CHECK": "false",
                    "PYTHONUTF8": "1",
                },
            )
        except SubprocessExecutionError:
            return None
        if res.returncode != 0:
            return None
        lines = (res.stdout or res.stderr).splitlines()
        if lines and lines[0].strip():
            self._cached_version = lines[0].strip()
            return self._cached_version
        return None

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        exe = self.executable_path()
        if not exe:
            raise RuntimeError("Semgrep executable is not installed on this host.")

        config = self.rules_config_path()
        if config.lower() == "auto":
            raise ValueError("Semgrep '--config auto' is disabled to prevent unintended registry logins.")
        if not config.startswith("p/") and not Path(config).is_file():
            raise RuntimeError("Configured Semgrep rules file does not exist.")

        is_archive = bool(scan_input.options.get("is_archive"))
        extracted_opt = scan_input.options.get("extracted_dir")
        primary_opt = scan_input.options.get("primary_path")
        if is_archive and isinstance(extracted_opt, str) and extracted_opt.strip():
            source_path = Path(extracted_opt)
        elif isinstance(primary_opt, str) and primary_opt.strip():
            source_path = Path(primary_opt)
        else:
            source_path = Path(scan_input.input_reference)

        raw_display = scan_input.options.get("display_name")
        display_name = (
            raw_display.strip()
            if isinstance(raw_display, str) and raw_display.strip()
            else source_path.name
        )

        cancel_opt = scan_input.options.get("cancel_check")
        cancel_fn = cancel_opt if callable(cancel_opt) else None
        max_output_bytes = int(
            scan_input.options.get("max_output_bytes", self._settings.scanner_max_output_bytes)
        )
        per_rule_timeout = max(5, min(30, int(scan_input.timeout_seconds // 2)))

        with tempfile.TemporaryDirectory(prefix="websentry_semgrep_") as tmp_dir:
            stage_root = Path(tmp_dir)
            staged_target, staged_count = _stage_target(
                source_path,
                is_archive=is_archive,
                display_name=display_name,
                stage_root=stage_root,
            )

            cmd = [
                exe,
                "scan",
                "--config",
                config,
                "--json",
                "--metrics=off",
                "--disable-version-check",
                "--no-git-ignore",
                "--exclude-binary-files",
                "--timeout",
                str(per_rule_timeout),
                "--max-memory",
                str(self._settings.semgrep_max_memory_mb),
                str(staged_target),
            ]
            extra_env = {
                "SEMGREP_SEND_METRICS": "off",
                "SEMGREP_ENABLE_VERSION_CHECK": "false",
                "PYTHONUTF8": "1",
            }
            try:
                proc_result = run_safe_subprocess(
                    cmd,
                    timeout_seconds=float(scan_input.timeout_seconds),
                    max_output_bytes=max_output_bytes,
                    cwd=tmp_dir,
                    extra_env=extra_env,
                    cancel_check=cancel_fn,
                )
            except (SubprocessCancelledError, SubprocessTimeoutError):
                raise
            except SubprocessExecutionError as exc:
                raise RuntimeError(truncate_safe(str(exc), 400)) from exc

            stdout = (proc_result.stdout or "").strip()
            stderr = (proc_result.stderr or "").strip()

            # Semgrep exit 0 = OK, exit 1 = findings found (with JSON stdout).
            if proc_result.returncode not in (0, 1):
                detail = truncate_safe((stderr or stdout).replace("\n", " "), 260)
                raise RuntimeError(f"Semgrep failed with exit code {proc_result.returncode}: {detail}")

            if not stdout:
                if proc_result.returncode == 0:
                    return ScannerResult(
                        source=self.source,
                        findings=[],
                        raw_summary={"staged_files": staged_count, "findings_emitted": 0},
                        logs=[f"Semgrep scanned {staged_count} file(s) with 0 findings."],
                    )
                raise RuntimeError(
                    f"Semgrep exited with code {proc_result.returncode} and empty JSON output."
                )

            findings, parse_errors = _parse_semgrep_json(
                stdout,
                stage_root,
                display_name,
                self._cached_version,
            )

        logs = [
            f"Semgrep scanned {staged_count} isolated source file(s) using deterministic local rules (--metrics=off).",
            f"Generated {len(findings)} raw SAST finding(s) prior to deduplication.",
        ]
        if parse_errors:
            logs.append(f"Semgrep reported {len(parse_errors)} partial parse/scanner note(s).")

        return ScannerResult(
            source=self.source,
            findings=findings,
            raw_summary={
                "staged_files": staged_count,
                "rules_config": Path(config).name if not config.startswith("p/") else config,
                "findings_emitted": len(findings),
                "returncode": proc_result.returncode,
                "duration_ms": proc_result.duration_ms,
                "telemetry": "disabled (--metrics=off)",
            },
            logs=logs,
        )
