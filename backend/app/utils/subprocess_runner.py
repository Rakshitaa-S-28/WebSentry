"""Safe subprocess execution helper for external CLI scanners (Phase 6).

Security guarantees:
- Always uses ``shell=False`` with an explicit argument list.
- Builds a minimal allowlisted environment dictionary (NEVER inherits
  ``os.environ`` directly so ``MONGODB_URI`` and ``JWT_SECRET_KEY`` cannot
  leak into child processes or crash dumps).
- Enforces strict wall-clock timeouts and optional mid-run cancel checks.
- Caps captured stdout and stderr byte counts to prevent memory exhaustion.
- Terminates runaway processes cleanly with ``proc.terminate()`` -> grace
  period -> ``proc.kill()`` (never hangs Windows ``taskkill``).
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

_SAFE_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "LANG",
    "LC_ALL",
)


class SubprocessExecutionError(RuntimeError):
    """Raised when launching or reading from an external scanner process fails."""


class SubprocessTimeoutError(SubprocessExecutionError):
    """Raised when a scanner exceeds its configured execution timeout."""


class SubprocessCancelledError(SubprocessExecutionError):
    """Raised when a user cancels an assessment while its scanner is running."""


class SubprocessOutputLimitError(SubprocessExecutionError):
    """Raised when scanner output exceeds the configured byte limit."""


@dataclass(frozen=True)
class SubprocessResult:
    """Captured output from a completed safe subprocess execution."""

    returncode: int
    stdout: str
    stderr: str
    duration_ms: int


def build_sanitized_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal environment dict containing zero application secrets."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    if extra_env:
        for key, val in extra_env.items():
            # Defense-in-depth: refuse accidental secret injection.
            upper = key.upper()
            if any(bad in upper for bad in ("MONGODB_URI", "JWT_SECRET", "PASSWORD")):
                continue
            env[key] = val
    return env


def _drain_stream(
    stream,
    sink: bytearray,
    max_bytes: int,
    overflow_flag: list[bool],
) -> None:
    """Read a pipe in chunks without exceeding ``max_bytes``."""
    try:
        while True:
            chunk = stream.read(16384)
            if not chunk:
                break
            remaining = max_bytes - len(sink)
            if remaining <= 0:
                overflow_flag[0] = True
                break
            if len(chunk) > remaining:
                sink.extend(chunk[:remaining])
                overflow_flag[0] = True
                break
            sink.extend(chunk)
    except Exception:
        return
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    """Stop a subprocess cleanly with a short grace period before force-kill."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass
    except Exception:
        pass


def run_safe_subprocess(
    args: Sequence[str],
    *,
    timeout_seconds: float = 120.0,
    max_output_bytes: int = 10 * 1024 * 1024,
    cwd: Path | str | None = None,
    extra_env: dict[str, str] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    poll_interval: float = 0.25,
) -> SubprocessResult:
    """Execute an external command safely with timeout, env isolation, and caps."""
    if not args or not all(isinstance(a, str) for a in args):
        raise SubprocessExecutionError("Command arguments must be a non-empty list of strings.")

    env = build_sanitized_env(extra_env)
    start = time.monotonic()

    try:
        proc = subprocess.Popen(
            list(args),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
        )
    except FileNotFoundError as exc:
        raise SubprocessExecutionError(
            f"Required executable '{args[0]}' was not found on this host."
        ) from exc
    except OSError as exc:
        raise SubprocessExecutionError(
            f"Failed to launch scanner process: {type(exc).__name__}."
        ) from exc

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    stdout_overflow = [False]
    stderr_overflow = [False]

    t_out = threading.Thread(
        target=_drain_stream,
        args=(proc.stdout, stdout_buf, max_output_bytes, stdout_overflow),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream,
        args=(proc.stderr, stderr_buf, min(max_output_bytes, 1024 * 1024), stderr_overflow),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    try:
        while proc.poll() is None:
            if stdout_overflow[0]:
                _terminate_process(proc)
                raise SubprocessOutputLimitError(
                    "Scanner output exceeded the maximum allowed byte limit."
                )
            if cancel_check is not None and cancel_check():
                _terminate_process(proc)
                raise SubprocessCancelledError("Assessment was cancelled during execution.")
            if (time.monotonic() - start) >= timeout_seconds:
                _terminate_process(proc)
                raise SubprocessTimeoutError(
                    f"Scanner exceeded timeout limit ({int(timeout_seconds)} seconds)."
                )
            time.sleep(poll_interval)
    finally:
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    if stdout_overflow[0]:
        raise SubprocessOutputLimitError(
            "Scanner output exceeded the maximum allowed byte limit."
        )

    duration_ms = int((time.monotonic() - start) * 1000)
    return SubprocessResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout_buf.decode("utf-8", errors="replace"),
        stderr=stderr_buf.decode("utf-8", errors="replace"),
        duration_ms=duration_ms,
    )
