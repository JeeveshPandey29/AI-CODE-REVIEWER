"""Safe subprocess execution helpers for external static analysis scanners.

Safety guarantees:
- Never uses shell=True.
- Always enforces a timeout.
- Never runs build commands or executes target code.
- Handles missing binaries, permission errors, and malformed output gracefully.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CommandResult:
    available: bool
    executed: bool
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    error: str | None = None


def which_tool(name: str) -> str | None:
    return shutil.which(name)


def run_scanner_command(
    argv: list[str],
    *,
    cwd: Path,
    timeout_seconds: int = 60,
    env: dict[str, str] | None = None,
) -> CommandResult:
    """Run an external scanner binary safely (no shell, bounded timeout)."""
    start = time.monotonic()
    exe = shutil.which(argv[0]) if not Path(argv[0]).is_file() else argv[0]
    if not exe:
        return CommandResult(
            available=False,
            executed=False,
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=0,
            error=f"Executable '{argv[0]}' not found in PATH.",
        )

    cmd = [exe, *argv[1:]]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
            env=env,
        )
        duration_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            available=True,
            executed=True,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_ms=duration_ms,
        )
    except subprocess.TimeoutExpired:
        duration_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            available=True,
            executed=True,
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=duration_ms,
            error=f"Scanner timed out after {timeout_seconds}s.",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        duration_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            available=True,
            executed=False,
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=duration_ms,
            error=f"Failed to execute scanner: {exc}",
        )
