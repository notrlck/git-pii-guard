"""Unit tests for the git-pii-guard scanner using synthetic fixtures."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guard import scan  # noqa: E402

SCAN_SCRIPT = ROOT / "guard" / "scan.py"


def dirty_windows_path() -> str:
    return "open " + "C" + ":" + "\\" + "Users" + "\\" + "alice" + "\\" + "notes.txt"


def dirty_unix_home_path() -> str:
    return "open " + "/" + "Users" + "/" + "alice" + "/" + "work"


def dirty_pdb_path() -> str:
    return (
        "debug "
        + "\\" * 2
        + "builds"
        + "\\"
        + "agent"
        + "\\"
        + "service."
        + "p"
        + "db"
    )


def dirty_email() -> str:
    return "contact " + "name" + "@" + "mailbox" + "." + "invalid"


def dirty_github_token() -> str:
    return "token=" + "gh" + "p_" + "A" * 24


def dirty_fine_grained_token() -> str:
    return "token=" + "github_" + "pat_" + "B" * 24


def dirty_openai_token() -> str:
    return "key=" + "s" + "k-" + "C" * 24


class ScanTextTests(unittest.TestCase):
    def test_clean_text_has_no_findings(self) -> None:
        clean = "\n".join(
            [
                "Docs at https://github.com/notrlck/example-project",
                "Version 1.2.3 is current; status is OK.",
                "Allowed: " + "user" + "@" + "example.com",
                "Allowed: " + "bot" + "@" + "users.noreply.github.com",
                "Allowed: " + "dev" + "@" + "sub.example.org",
            ]
        )
        self.assertEqual(scan.scan_text(clean, "clean.md"), [])

    def test_ignored_email_domains(self) -> None:
        for text in (
            "owner" + "@" + "users.noreply.github.com",
            "someone" + "@" + "example.com",
            "someone" + "@" + "sub.example.net",
        ):
            with self.subTest(text=text):
                self.assertEqual(scan.scan_text(text, "allowed.txt"), [])

    def test_synthetic_dirty_fixtures(self) -> None:
        fixtures = [
            ("windows drive path", dirty_windows_path(), "local_drive_path"),
            ("unix home path", dirty_unix_home_path(), "unix_home_path"),
            ("pdb path", dirty_pdb_path(), "pdb_path"),
            ("email address", dirty_email(), "email"),
            ("github token", dirty_github_token(), "api_token"),
            ("fine-grained github token", dirty_fine_grained_token(), "api_token"),
            ("openai-style token", dirty_openai_token(), "api_token"),
        ]
        for label, text, expected_rule in fixtures:
            with self.subTest(label=label):
                findings = scan.scan_text(text, "dirty.txt")
                self.assertTrue(findings, f"expected a finding for {label}")
                self.assertIn(expected_rule, {finding.rule for finding in findings})
                self.assertTrue(all(finding.line == 1 for finding in findings))

    def test_masks_tokens_and_emails_in_formatting(self) -> None:
        token = scan.scan_text(dirty_github_token(), "dirty.txt")[0]
        rendered_token = scan.format_finding(token)
        self.assertNotIn("A" * 10, rendered_token)
        self.assertIn("***", rendered_token)

        email = next(
            finding
            for finding in scan.scan_text(dirty_email(), "dirty.txt")
            if finding.rule == "email"
        )
        rendered_email = scan.format_finding(email)
        self.assertNotIn("name@", rendered_email)
        self.assertIn("***@", rendered_email)


class CliTests(unittest.TestCase):
    def test_path_clean_and_dirty_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clean_file = root / "clean.txt"
            clean_file.write_text("status ok\n", encoding="utf-8")
            clean_proc = subprocess.run(
                [sys.executable, str(SCAN_SCRIPT), "--path", str(clean_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean_proc.returncode, 0, clean_proc.stderr)
            self.assertIn("clean", clean_proc.stdout)

            dirty_file = root / "dirty.txt"
            dirty_file.write_text(dirty_windows_path() + "\n", encoding="utf-8")
            dirty_proc = subprocess.run(
                [sys.executable, str(SCAN_SCRIPT), "--path", str(dirty_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dirty_proc.returncode, 1)
            self.assertIn("local_drive_path", dirty_proc.stdout)

    def test_staged_diff_clean_and_dirty_exit_codes(self) -> None:
        git = shutil.which("git")
        if not git:
            self.skipTest("git executable not available")
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            subprocess.run(
                [git, "init", "-q"], cwd=repo, check=True, capture_output=True
            )
            subprocess.run(
                [git, "config", "user.name", "Test User"],
                cwd=repo,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [git, "config", "user.email", "test" + "@" + "example.com"],
                cwd=repo,
                check=True,
                capture_output=True,
            )

            target = repo / "notes.txt"
            target.write_text("clean line\n", encoding="utf-8")
            subprocess.run(
                [git, "add", "notes.txt"], cwd=repo, check=True, capture_output=True
            )
            clean_proc = subprocess.run(
                [sys.executable, str(SCAN_SCRIPT), "--staged"],
                cwd=repo,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean_proc.returncode, 0, clean_proc.stderr)

            target.write_text(dirty_windows_path() + "\n", encoding="utf-8")
            subprocess.run(
                [git, "add", "notes.txt"], cwd=repo, check=True, capture_output=True
            )
            dirty_proc = subprocess.run(
                [sys.executable, str(SCAN_SCRIPT), "--staged"],
                cwd=repo,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dirty_proc.returncode, 1)
            self.assertIn("local_drive_path", dirty_proc.stdout)


if __name__ == "__main__":
    unittest.main()
