[![CI](https://github.com/notrlck/git-pii-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/notrlck/git-pii-guard/actions/workflows/ci.yml)

# git-pii-guard

A tiny, dependency-free privacy and local-path scrubber for Git workflows. It scans either staged diff additions or a target file/directory and exits nonzero when it finds likely leaks, so machine-specific paths, personal identifiers, or API tokens do not get committed by accident.

## What It Detects

- **Local drive paths** — Windows drive-letter paths (a drive letter, colon, and backslash such as a user profile path) and macOS home-directory paths under `/Users`.
- **Email addresses** — Generic address patterns, while ignoring Git's `users.noreply.github.com` addresses and reserved example domains (`example.com`, `example.org`, `example.net`, and their subdomains).
- **PDB paths** — Windows drive, UNC, and absolute debug-symbol paths ending in the PDB extension.
- **Common API tokens** — GitHub classic tokens (`ghp_` and sibling prefixes), fine-grained GitHub tokens (`github_pat_`), OpenAI-style keys (`sk-`), Slack tokens, AWS access key ids, Google API keys, GitLab tokens, PyPI tokens, and npm tokens.

Matches are reported with file, line, column, and rule name. Token and email values are masked in the report; non-secret path matches are shown for fixing. The scanner is intentionally deterministic and uses only the Python 3 standard library.

## Quick Start

Run it standalone against the current tree:

```bash
python3 guard/scan.py --path .
```

Scan a single file:

```bash
python3 guard/scan.py --path path/to/file.txt
```

Scan only added lines in the staged Git diff:

```bash
python3 guard/scan.py --staged
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Clean — no findings |
| `1` | Findings detected |
| `2` | Usage, Git, or file-read error |

## Use as a Git `pre-commit` Hook

The repository includes a minimal shell wrapper at `hooks/pre-commit` that calls `guard/scan.py --staged`. It expects `guard/scan.py` to be available at `guard/scan.py` relative to the repository root (the working directory Git uses when running hooks).

To use it in this repository:

```bash
cp hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

To use it in another repository, vendor this repository's `guard/` directory at that project's root and install the wrapper the same way, or call `guard/scan.py --staged` from your existing hook script. The hook blocks the commit when `--staged` exits `1`.

## What Gets Scanned

- `--staged` inspects added lines from `git diff --cached` and maps findings back to the new file path and line number. Unstaged edits are not scanned; stage the files you want checked.
- `--path` walks a directory tree in sorted order or scans a single file. `.git` metadata directories and binary files (files containing NUL bytes) are skipped.
- The scanner is text-based and heuristic. Treat a clean run as one useful layer of defense, not a guarantee against every possible secret format.

## Repository Layout

```text
git-pii-guard/
├── README.md
├── .github/
│   └── workflows/
│       └── ci.yml              # Runs unit tests and a self-scan smoke check
├── guard/
│   ├── __init__.py
│   └── scan.py                 # Stdlib-only scanner and CLI
├── hooks/
│   └── pre-commit              # Minimal staged-diff hook wrapper
├── tests/
│   └── test_scan.py            # unittest suite with synthetic clean/dirty fixtures
├── LICENSE
└── .gitignore
```

The test fixtures are entirely synthetic and generated from string fragments; they contain no real secrets, paths, or personal data.
