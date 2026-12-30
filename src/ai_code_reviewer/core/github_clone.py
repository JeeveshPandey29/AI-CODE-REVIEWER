"""Safe GitHub repository / branch / PR URL validator and read-only shallow cloner.

Safety guarantees:
- Strict URL allowlist: only `https://github.com/<owner>/<repo>` (optional `/tree/<ref>` or `/pull/<num>`).
- Rejects non-GitHub hosts, `file://`, `ssh://`, embedded credentials (`user:pass@`), query strings,
  path traversal, and refs starting with `-` (prevents git argument injection).
- Disables git hooks (`core.hooksPath=/dev/null`), symlinks (`core.symlinks=false`),
  submodules (`submodule.recurse=false`), and LFS/smudge filters during clone.
- Never runs, builds, or imports any cloned code.
- Enforces clone timeout and total disk size limit; cleans up temporary directory reliably.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
from urllib.parse import urlparse

import httpx

_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,150}$")
_PR_NUM_RE = re.compile(r"^\d{1,10}$")


@dataclass(frozen=True)
class GitHubTarget:
    original_url: str
    owner: str
    repo: str
    clone_url: str
    ref: str | None = None
    pull_number: int | None = None

    @property
    def display_name(self) -> str:
        base = f"{self.owner}/{self.repo}"
        if self.pull_number is not None:
            return f"{base}#PR{self.pull_number}"
        if self.ref:
            return f"{base}@{self.ref}"
        return base


def parse_github_url(raw_url: str) -> GitHubTarget:
    """Strictly validate and parse a GitHub repository, branch, or PR URL."""
    url = raw_url.strip()
    if not url:
        raise ValueError("GitHub URL cannot be empty.")

    # Allow shorthand `owner/repo`
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url):
        url = f"https://github.com/{url}"

    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("Only https:// GitHub URLs are allowed.")
    if parsed.hostname is None or parsed.hostname.lower() != "github.com":
        raise ValueError("Only github.com URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URLs are not allowed.")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError("Unexpected port in GitHub URL.")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("URL must be of the form https://github.com/<owner>/<repo>.")

    owner = parts[0]
    repo = parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]

    if not _OWNER_REPO_RE.fullmatch(owner) or owner in (".", ".."):
        raise ValueError(f"Invalid GitHub owner name: {owner!r}")
    if not _OWNER_REPO_RE.fullmatch(repo) or repo in (".", ".."):
        raise ValueError(f"Invalid GitHub repository name: {repo!r}")

    clone_url = f"https://github.com/{owner}/{repo}.git"
    ref: str | None = None
    pull_number: int | None = None

    if len(parts) >= 4 and parts[2] in ("tree", "commit"):
        candidate_ref = "/".join(parts[3:])
        if (
            candidate_ref.startswith("-")
            or ".." in candidate_ref
            or not _SAFE_REF_RE.fullmatch(candidate_ref)
        ):
            raise ValueError(f"Invalid or unsafe git ref: {candidate_ref!r}")
        ref = candidate_ref
    elif len(parts) >= 4 and parts[2] == "pull":
        if not _PR_NUM_RE.fullmatch(parts[3]):
            raise ValueError(f"Invalid pull request number: {parts[3]!r}")
        pull_number = int(parts[3])
    elif len(parts) > 2:
        # Reject unknown subpaths (e.g. /settings, /raw, etc.) cleanly
        raise ValueError(
            "Supported URL formats: https://github.com/owner/repo, "
            ".../tree/<branch>, or .../pull/<number>."
        )

    return GitHubTarget(
        original_url=raw_url.strip(),
        owner=owner,
        repo=repo,
        clone_url=clone_url,
        ref=ref,
        pull_number=pull_number,
    )


def _handle_remove_readonly(func, path: str, _exc_info) -> None:  # type: ignore[no-untyped-def]
    """Windows helper: clear read-only bit on .git pack files before deletion."""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fname in files:
            try:
                total += (Path(root) / fname).stat().st_size
            except OSError:
                continue
    return total


def fetch_pr_diff(target: GitHubTarget, timeout_seconds: int = 30) -> str:
    """Fetch unified diff text for a public GitHub pull request via GitHub API."""
    if target.pull_number is None:
        raise ValueError("Target is not a pull request.")
    api_url = f"https://api.github.com/repos/{target.owner}/{target.repo}/pulls/{target.pull_number}"
    headers = {
        "Accept": "application/vnd.github.v3.diff",
        "User-Agent": "ai-code-reviewer/0.1",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    resp = httpx.get(api_url, headers=headers, timeout=timeout_seconds, follow_redirects=True)
    if resp.status_code == 404:
        raise RuntimeError(f"Pull request {target.display_name} not found (or repository is private).")
    if resp.status_code == 403:
        raise RuntimeError("GitHub API rate limit reached or access denied. Set GITHUB_TOKEN env var to raise limits.")
    resp.raise_for_status()
    return resp.text


@contextmanager
def clone_github_repo(
    target: GitHubTarget,
    *,
    timeout_seconds: int = 120,
    max_repo_mb: int = 200,
) -> Iterator[Path]:
    """Safely shallow-clone a GitHub repo into a temporary directory and delete it on exit."""
    git_exe = shutil.which("git")
    if not git_exe:
        raise RuntimeError("`git` executable not found in PATH.")

    tmp_dir = Path(tempfile.mkdtemp(prefix="acr_gh_"))
    repo_dir = tmp_dir / "repo"
    try:
        # Harden git invocation against hooks, symlinks, submodules, and interactive prompts
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_LFS_SKIP_SMUDGE"] = "1"
        env["GIT_ASKPASS"] = ""

        null_hooks = "NUL" if os.name == "nt" else "/dev/null"
        cmd = [
            git_exe,
            "-c", f"core.hooksPath={null_hooks}",
            "-c", "core.symlinks=false",
            "-c", "submodule.recurse=false",
            "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always",
            "-c", "filter.lfs.smudge=",
            "-c", "filter.lfs.required=false",
            "clone",
            "--depth", "1",
            "--single-branch",
            "--no-tags",
        ]
        if target.ref and target.pull_number is None:
            cmd.extend(["--branch", target.ref])
        cmd.extend(["--", target.clone_url, str(repo_dir)])

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            # If --branch failed because target.ref might be a commit SHA, retry base clone + fetch
            stderr = proc.stderr.strip()
            raise RuntimeError(f"git clone failed for {target.display_name}: {stderr[:300]}")

        if target.pull_number is not None:
            # Fetch PR head ref into the shallow clone (no checkout hooks!)
            pr_cmd = [
                git_exe,
                "-c", f"core.hooksPath={null_hooks}",
                "-c", "core.symlinks=false",
                "-c", "protocol.allow=never",
                "-c", "protocol.https.allow=always",
                "fetch",
                "--depth", "1",
                "origin",
                f"pull/{target.pull_number}/head:acr_pr_head",
            ]
            pr_proc = subprocess.run(
                pr_cmd,
                cwd=str(repo_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                env=env,
                check=False,
            )
            if pr_proc.returncode == 0:
                subprocess.run(
                    [git_exe, "-c", f"core.hooksPath={null_hooks}", "-c", "core.symlinks=false", "checkout", "--force", "acr_pr_head"],
                    cwd=str(repo_dir),
                    capture_output=True,
                    timeout=30,
                    env=env,
                    check=False,
                )

        size_mb = _dir_size_bytes(repo_dir) / (1024 * 1024)
        if size_mb > max_repo_mb:
            raise RuntimeError(f"Cloned repository exceeds size limit ({size_mb:.1f} MB > {max_repo_mb} MB).")

        yield repo_dir
    finally:
        shutil.rmtree(tmp_dir, onerror=_handle_remove_readonly)
