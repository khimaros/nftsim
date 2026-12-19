"""static checks on .github/workflows/release.yml and release tooling."""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/release.yml"
BUMP_SCRIPT = ROOT / "scripts/bump.py"
SHA_USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
FULL_SHA = re.compile(r"^[^@]+@[0-9a-f]{40}$")
BAD_TAG_GLOB = re.compile(r"v\[0-9\]\+")


class ReleaseWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def test_exists_and_ascii(self):
        self.assertTrue(WORKFLOW.is_file())
        self.assertTrue(self.text.isascii(), "workflow must be ASCII only")

    def test_tag_glob_has_no_regex_plus(self):
        top = self.text.split("\njobs:", 1)[0]
        self.assertIsNone(
            BAD_TAG_GLOB.search(top),
            "github actions tag filters use glob syntax, not regex '+'",
        )
        self.assertIn("v[0-9]*.[0-9]*.[0-9]*", top)

    def test_actions_pinned_to_full_sha(self):
        uses = [
            m.group(1)
            for line in self.text.splitlines()
            if (m := SHA_USES.match(line))
        ]
        self.assertTrue(uses, "expected at least one uses: step")
        for ref in uses:
            self.assertRegex(ref, FULL_SHA, f"action not pinned to 40-char sha: {ref}")

    def test_concurrency_and_least_privilege(self):
        self.assertIn("cancel-in-progress: false", self.text)
        # top-level permissions must be read-only (write belongs only on publish)
        top = self.text.split("\njobs:", 1)[0]
        self.assertIn("contents: read", top)
        self.assertNotIn("contents: write", top)

    def test_no_workflow_level_secrets(self):
        top = self.text.split("\njobs:", 1)[0]
        self.assertNotIn(
            "secrets.", top, "scope secrets to individual steps, not workflow env"
        )

    def test_uses_gh_release_and_checksums(self):
        self.assertNotIn("softprops/action-gh-release", self.text)
        self.assertIn("gh release create", self.text)
        self.assertIn("SHA256SUMS", self.text)

    def test_cargo_build_locked_and_remapped(self):
        if "cargo build" in self.text:
            self.assertIn("--locked", self.text)
            self.assertIn("--remap-path-prefix", self.text)

    def test_manifest_version_matches_tag(self):
        self.assertIn(
            "GITHUB_REF_NAME#v",
            self.text,
            "check job must verify manifest version == tag",
        )

    def test_no_git_describe_build_rs_override(self):
        self.assertFalse(
            (ROOT / "build.rs").exists(),
            "use Cargo.toml CARGO_PKG_VERSION instead of a build.rs tag override",
        )


class BumpScriptTest(unittest.TestCase):
    def _run_bump(self, initial: str, *extra_args: str) -> tuple[str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = pathlib.Path(tmp)
            cargo_toml = tmp_root / "Cargo.toml"
            cargo_toml.write_text(
                f'[package]\nname = "demo"\nversion = "{initial}"\nedition = "2024"\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(BUMP_SCRIPT), "--root", str(tmp_root), *extra_args],
                capture_output=True,
                text=True,
                check=True,
            )
            return cargo_toml.read_text(encoding="utf-8"), proc.stdout

    def test_default_minor_bump_resets_patch(self):
        updated, out = self._run_bump("0.9.6")
        self.assertIn('version = "0.10.0"', updated)
        self.assertIn("git tag v0.10.0", out)

    def test_patch_major_and_explicit_version(self):
        updated, _ = self._run_bump("1.2.3", "--level", "patch")
        self.assertIn('version = "1.2.4"', updated)

        updated, _ = self._run_bump("1.2.3", "--level", "major")
        self.assertIn('version = "2.0.0"', updated)

        updated, out = self._run_bump("1.2.3", "--version", "v3.4.5")
        self.assertIn('version = "3.4.5"', updated)
        self.assertIn("git tag v3.4.5", out)

    def test_refreshes_local_cargo_lock_with_empty_cargo_home(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            tempfile.TemporaryDirectory() as empty_cargo_home,
        ):
            tmp_root = pathlib.Path(tmp)
            shutil.copy2(ROOT / "Cargo.toml", tmp_root / "Cargo.toml")
            shutil.copy2(ROOT / "Cargo.lock", tmp_root / "Cargo.lock")
            orig_lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
            env = dict(os.environ, CARGO_HOME=empty_cargo_home)
            subprocess.run(
                [sys.executable, str(BUMP_SCRIPT), "--root", str(tmp_root), "--version", "0.9.0"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            lock_text = (tmp_root / "Cargo.lock").read_text(encoding="utf-8")
            self.assertIn('name = "nftsim"\nversion = "0.9.0"', lock_text)
            # third-party entries must stay untouched
            self.assertEqual(
                lock_text.replace('name = "nftsim"\nversion = "0.9.0"', 'name = "nftsim"\nversion = "0.1.0"', 1),
                orig_lock,
            )


if __name__ == "__main__":
    unittest.main()
