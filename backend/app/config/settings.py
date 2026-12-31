"""Environment-based application settings for WebSentry.

Uses the Python standard library to read an optional local `.env` file in the
repository root without overriding real operating-system environment variables.
All credentials (such as MONGODB_URI) must live in environment variables — never
hardcoded in source files.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[3]  # E:\WebSentry
ENV_FILE = BASE_DIR / ".env"


def _load_dotenv_file(path: Path) -> None:
    """Minimal `.env` loader (KEY=VALUE lines only) for local development."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv_file(ENV_FILE)


def _parse_origins(raw: str) -> list[str]:
    """Convert a comma-separated CORS origins string into a clean list."""
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def _parse_bool(raw: str, default: bool = False) -> bool:
    """Parse common boolean environment variable strings safely."""
    if not raw:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(raw: str, default: int, minimum: int = 1) -> int:
    """Parse an integer environment variable safely with a lower bound."""
    try:
        value = int(raw)
        return value if value >= minimum else default
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    app_name: str = os.getenv("APP_NAME", "WebSentry")
    app_env: str = os.getenv("APP_ENV", "development")
    app_version: str = os.getenv("APP_VERSION", "0.1.0")
    allowed_origins: tuple[str, ...] = tuple(
        _parse_origins(
            os.getenv(
                "ALLOWED_ORIGINS",
                "http://localhost:5173,http://127.0.0.1:5173",
            )
        )
    )

    # --- MongoDB Configuration (local URI or Atlas mongodb+srv://) ---
    mongodb_uri: str = os.getenv("MONGODB_URI", "")
    mongodb_db_name: str = os.getenv("MONGODB_DB_NAME", "websentry")
    mongodb_test_db_name: str = os.getenv("MONGODB_TEST_DB_NAME", "websentry_test")

    # --- Authentication / JWT (Phase 4) ---
    jwt_secret_key: str = os.getenv("JWT_SECRET_KEY", "")
    jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")
    access_token_expire_minutes: int = _parse_int(
        os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"),
        default=60,
        minimum=5,
    )
    auth_cookie_name: str = os.getenv("AUTH_COOKIE_NAME", "websentry_access_token")
    auth_cookie_secure: bool = _parse_bool(
        os.getenv("AUTH_COOKIE_SECURE", ""),
        default=(os.getenv("APP_ENV", "development").strip().lower() == "production"),
    )
    auth_cookie_samesite: str = (
        os.getenv("AUTH_COOKIE_SAMESITE", "lax").strip().lower() or "lax"
    )
    mongodb_server_selection_timeout_ms: int = _parse_int(
        os.getenv("MONGODB_SERVER_SELECTION_TIMEOUT_MS", "3000"),
        default=3000,
        minimum=500,
    )
    mongodb_connect_timeout_ms: int = _parse_int(
        os.getenv("MONGODB_CONNECT_TIMEOUT_MS", "3000"),
        default=3000,
        minimum=500,
    )
    mongodb_socket_timeout_ms: int = _parse_int(
        os.getenv("MONGODB_SOCKET_TIMEOUT_MS", "5000"),
        default=5000,
        minimum=500,
    )

    # --- Security & Storage Defaults ---
    # SSRF guard blocks localhost/private IPs by default. Only enable locally
    # for explicitly authorized lab environments.
    allow_private_scan_targets: bool = _parse_bool(
        os.getenv("ALLOW_PRIVATE_SCAN_TARGETS", "false"), default=False
    )
    max_upload_size_mb: int = _parse_int(
        os.getenv("MAX_UPLOAD_SIZE_MB", "25"), default=25, minimum=1
    )
    max_extracted_size_mb: int = _parse_int(
        os.getenv("MAX_EXTRACTED_SIZE_MB", "50"), default=50, minimum=1
    )
    max_archive_files: int = _parse_int(
        os.getenv("MAX_ARCHIVE_FILES", "500"), default=500, minimum=1
    )
    max_archive_compression_ratio: int = _parse_int(
        os.getenv("MAX_ARCHIVE_COMPRESSION_RATIO", "50"), default=50, minimum=2
    )
    assessment_rate_limit_per_min: int = _parse_int(
        os.getenv("ASSESSMENT_RATE_LIMIT_PER_MIN", "10"), default=10, minimum=1
    )
    url_dns_resolve_check: bool = _parse_bool(
        os.getenv("URL_DNS_RESOLVE_CHECK", "true"), default=True
    )
    upload_dir: Path = BASE_DIR / os.getenv("UPLOAD_DIR", "uploads")
    reports_dir: Path = BASE_DIR / os.getenv("REPORTS_DIR", "reports")

    # --- Phase 6: Scanner & Analyzer Execution Defaults ---
    max_concurrent_scans: int = _parse_int(
        os.getenv("MAX_CONCURRENT_SCANS", "2"), default=2, minimum=1
    )
    scanner_timeout_custom: int = _parse_int(
        os.getenv("SCANNER_TIMEOUT_CUSTOM", "30"), default=30, minimum=5
    )
    scanner_timeout_osv: int = _parse_int(
        os.getenv("SCANNER_TIMEOUT_OSV", "120"), default=120, minimum=10
    )
    scanner_timeout_semgrep: int = _parse_int(
        os.getenv("SCANNER_TIMEOUT_SEMGREP", "180"), default=180, minimum=10
    )
    scanner_timeout_zap: int = _parse_int(
        os.getenv("SCANNER_TIMEOUT_ZAP", "300"), default=300, minimum=15
    )
    scanner_max_output_bytes: int = _parse_int(
        os.getenv("SCANNER_MAX_OUTPUT_BYTES", str(10 * 1024 * 1024)),
        default=10 * 1024 * 1024,
        minimum=65536,
    )
    zap_base_url: str = os.getenv("ZAP_BASE_URL", "")
    zap_api_key: str = os.getenv("ZAP_API_KEY", "")
    zap_enable_active_scan: bool = _parse_bool(
        os.getenv("ZAP_ENABLE_ACTIVE_SCAN", "false"), default=False
    )
    zap_max_spider_children: int = _parse_int(
        os.getenv("ZAP_MAX_SPIDER_CHILDREN", "100"), default=100, minimum=1
    )
    zap_max_spider_depth: int = _parse_int(
        os.getenv("ZAP_MAX_SPIDER_DEPTH", "3"), default=3, minimum=1
    )
    semgrep_bin: str = os.getenv("SEMGREP_BIN", "semgrep")
    semgrep_config: str = os.getenv("SEMGREP_CONFIG", "")
    semgrep_max_memory_mb: int = _parse_int(
        os.getenv("SEMGREP_MAX_MEMORY_MB", "1024"),
        default=1024,
        minimum=256,
    )
    osv_scanner_bin: str = os.getenv("OSV_SCANNER_BIN", "osv-scanner")

    def __repr__(self) -> str:
        """Never leak mongodb_uri, jwt_secret_key, zap_api_key, or credentials."""
        return (
            f"Settings(app_name={self.app_name!r}, app_env={self.app_env!r}, "
            f"app_version={self.app_version!r}, "
            f"mongodb_configured={bool(self.mongodb_uri)}, "
            f"mongodb_db_name={self.mongodb_db_name!r}, "
            f"jwt_configured={bool(self.jwt_secret_key)}, "
            f"jwt_algorithm={self.jwt_algorithm!r}, "
            f"auth_cookie_secure={self.auth_cookie_secure!r}, "
            f"auth_cookie_samesite={self.auth_cookie_samesite!r}, "
            f"zap_configured={bool(self.zap_base_url)}, "
            f"allow_private_scan_targets={self.allow_private_scan_targets!r})"
        )


settings = Settings()
