#!/usr/bin/env python3
"""Scan staged Git diffs or a filesystem path for privacy leaks.

Checks for local drive paths, email addresses, PDB debug paths, and common
API token patterns. Uses only the Python 3 standard library.

Exit codes:

* 0 - clean
* 1 - findings detected
* 2 - usage, Git, or file-read error
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

# Detector regexes. Token prefixes and path fragments are split or expressed
# as patterns so the scanner's own source stays clean when self-scanned.
_DRIVE_PATH = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\+[^\s\"'<>|`]+")

_UNIX_HOME_PATH = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    + "/"
    + "Users"
    + "/"
    + r"[A-Za-z0-9._-]+(?:/[^\s\"'<>|`]*)?"
)

_PDB_PATH = re.compile(
    r"(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/]+|\\\\[^\\\s\"']+\\|(?<![A-Za-z0-9_.-])/)"
    + r"[^\s\"'<>|`]*\."
    + "p"
    + "db"
    + r"\b",
    re.IGNORECASE,
)

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

_GH_TOKEN = re.compile(r"gh[pousr]_[A-Za-z0-9]{12,}")
_GH_FINE_GRAINED = re.compile(
    "github_" + "pat_" + r"[A-Za-z0-9_]{16,}"
)
_OPENAI_STYLE = re.compile(
    r"(?<![A-Za-z0-9])s" + r"k-[A-Za-z0-9_-]{16,}"
)
_SLACK_TOKEN = re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")
_AWS_ACCESS_KEY = re.compile(
    r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"
)
_GOOGLE_API_KEY = re.compile(r"AIza[0-9A-Za-z_-]{35}")
_GITLAB_TOKEN = re.compile(r"glpat-[A-Za-z0-9_-]{16,}")
_PYPI_TOKEN = re.compile(r"pypi-[A-Za-z0-9_-]{16,}")
_NPM_TOKEN = re.compile(r"npm_[A-Za-z0-9]{16,}")

TOKEN_PATTERNS = (
    _GH_TOKEN,
    _GH_FINE_GRAINED,
    _OPENAI_STYLE,
    _SLACK_TOKEN,
    _AWS_ACCESS_KEY,
    _GOOGLE_API_KEY,
    _GITLAB_TOKEN,
    _PYPI_TOKEN,
    _NPM_TOKEN,
)

_IGNORED_EMAIL_DOMAINS = {
    "users.noreply.github.com",
    "example.com",
    "example.org",
    "example.net",
    "example",
}


@dataclass(frozen=True)
class Finding:
    """A single privacy finding located at path:line:column."""

    rule: str
    path: str
    line: int
    column: int
    match: str


def _is_ignored_email(domain: str) -> bool:
    """Return True for GitHub noreply and reserved example domains."""
    normalized = domain.lower().strip(".")
    if normalized in _IGNORED_EMAIL_DOMAINS:
        return True
    return normalized.endswith(
        (".example.com", ".example.org", ".example.net", ".example")
    )


def scan_text(text: str, path: str = "<memory>", first_line: int = 1) -> list[Finding]:
    """Scan text content and return findings in deterministic order."""
    findings: list[Finding] = []
    seen: set[tuple[str, int, int]] = set()

    for line_number, line in enumerate(text.splitlines(), start=first_line):

        def add(rule: str, match: re.Match[str]) -> None:
            column = match.start() + 1
            key = (rule, line_number, column)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                Finding(
                    rule=rule,
                    path=path,
                    line=line_number,
                    column=column,
                    match=match.group(0),
                )
            )

        for match in _DRIVE_PATH.finditer(line):
            add("local_drive_path", match)

        for match in _UNIX_HOME_PATH.finditer(line):
            add("unix_home_path", match)

        for match in _PDB_PATH.finditer(line):
            add("pdb_path", match)

        for match in _EMAIL.finditer(line):
            value = match.group(0)
            _, separator, domain = value.rpartition("@")
            if separator and _is_ignored_email(domain):
                continue
            add("email", match)

        for pattern in TOKEN_PATTERNS:
            for match in pattern.finditer(line):
                add("api_token", match)

    return findings


def _scan_file(path: Path, display_path: str) -> list[Finding]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise OSError(f"cannot read {display_path}: {detail}") from exc

    # Skip binary files (NUL byte in the initial chunk).
    if b"\x00" in data[:4096]:
        return []

    text = data.decode("utf-8", errors="replace")
    return scan_text(text, display_path)


def scan_path(path: Path) -> list[Finding]:
    """Scan a single file or a directory tree (skipping .git metadata)."""
    target = Path(path)
    findings: list[Finding] = []

    if target.is_file():
        if target.is_symlink():
            return findings
        return _scan_file(target, target.as_posix())

    if not target.is_dir():
        raise FileNotFoundError(f"path not found: {target}")

    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(name for name in dirs if name != ".git")
        root_path = Path(root)
        for name in sorted(files):
            file_path = root_path / name
            if file_path.is_symlink() or not file_path.is_file():
                continue
            relative = file_path.relative_to(target).as_posix()
            findings.extend(_scan_file(file_path, relative))
    return findings


def _iter_staged_added_lines() -> Iterator[tuple[str, int, str]]:
    """Yield (file, new_line_number, content) for added staged diff lines."""
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.quotepath=false",
                "diff",
                "--cached",
                "--unified=0",
                "--no-color",
                "--no-ext-diff",
                "--diff-filter=ACMR",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"failed to run git: {exc}") from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        if not detail:
            detail = f"git exited with code {result.returncode}"
        raise RuntimeError(f"git diff --cached failed: {detail}")

    current_file: str | None = None
    new_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for raw in result.stdout.splitlines():
        if raw.startswith("diff --git "):
            current_file = None
            continue
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current_file = None
            else:
                if target.startswith("b/"):
                    target = target[2:]
                current_file = target
            continue
        if raw.startswith("@@"):
            match = hunk_re.match(raw)
            if match:
                new_line = int(match.group(1))
            continue
        if current_file is None:
            continue
        if raw.startswith("+"):
            if raw.startswith("+++"):
                continue
            yield current_file, new_line, raw[1:]
            new_line += 1
        elif raw.startswith(" "):
            new_line += 1


def scan_staged() -> list[Finding]:
    """Scan added lines in the staged Git diff."""
    findings: list[Finding] = []
    for file_name, line_number, content in _iter_staged_added_lines():
        findings.extend(scan_text(content, file_name, first_line=line_number))
    return findings


def _format_match(finding: Finding) -> str:
    value = finding.match
    if finding.rule == "api_token":
        if len(value) > 8:
            masked = value[:4] + "***" + value[-2:]
        elif len(value) > 4:
            masked = value[:2] + "***"
        else:
            masked = "***"
        return masked
    if finding.rule == "email":
        local, separator, domain = value.rpartition("@")
        if separator:
            prefix = local[:1] if local else ""
            return f"{prefix}***@{domain}"
        return "***"
    if len(value) > 80:
        return value[:77] + "..."
    return value


def format_finding(finding: Finding) -> str:
    """Render one finding for CLI output."""
    return (
        f"{finding.path}:{finding.line}:{finding.column}: "
        f"[{finding.rule}] {_format_match(finding)}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan staged Git diffs or a path for privacy leaks and API tokens."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--staged",
        action="store_true",
        help="Scan added lines in the staged Git diff (git diff --cached)",
    )
    group.add_argument(
        "--path",
        type=Path,
        help="Scan a target file or directory tree",
    )
    args = parser.parse_args(argv)

    try:
        if args.staged:
            findings = scan_staged()
            target_label = "staged changes"
        else:
            findings = scan_path(args.path)
            target_label = args.path.as_posix()
    except (OSError, RuntimeError) as exc:
        print(f"scan: error: {exc}", file=sys.stderr)
        return 2

    if findings:
        print(f"scan: {len(findings)} finding(s)")
        for finding in findings:
            print(f"  {format_finding(finding)}")
        return 1

    print(f"scan: clean ({target_label})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
