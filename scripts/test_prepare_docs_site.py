# SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for scripts/prepare-docs-site.py."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "prepare-docs-site.py"
SPEC = importlib.util.spec_from_file_location("prepare_docs_site", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


class PrepareDocsSiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "extension.rs").write_text("// stub\n", encoding="utf-8")
        (self.root / "crates" / "tempest-control-client").mkdir(parents=True)
        (self.root / "README.md").write_text("# Tempest\n", encoding="utf-8")
        (self.root / "INSTALL.md").write_text("# Install\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rewrites_doc_to_doc_and_repo_links(self) -> None:
        errors: list[str] = []
        src = (
            "See [`INSTALL.md`](INSTALL.md#linux-archives) and "
            "[`src/extension.rs`](src/extension.rs) and "
            "[client](crates/tempest-control-client).\n"
        )
        out = MOD.transform_markdown(src, "README.md", "index.md", self.root, errors)
        self.assertEqual(errors, [])
        self.assertIn("[`INSTALL.md`](getting-started/install.md#linux-archives)", out)
        self.assertIn(
            f"[`src/extension.rs`]({MOD.REPO_BLOB_BASE}/src/extension.rs)",
            out,
        )
        self.assertIn(
            f"[client]({MOD.REPO_TREE_BASE}/crates/tempest-control-client)",
            out,
        )

    def test_preserves_inline_code_and_fenced_blocks(self) -> None:
        errors: list[str] = []
        src = (
            "Inline `[not a link](missing.md)` and unclosed `backtick.\n"
            "```markdown\n"
            "[fenced](missing.md)\n"
            "```\n"
            "[real](INSTALL.md)\n"
        )
        out = MOD.transform_markdown(src, "README.md", "index.md", self.root, errors)
        self.assertEqual(errors, [])
        self.assertIn("`[not a link](missing.md)`", out)
        self.assertIn("[fenced](missing.md)", out)
        self.assertIn("[real](getting-started/install.md)", out)

    def test_rewrites_reference_style_links(self) -> None:
        errors: list[str] = []
        src = "[inst]: INSTALL.md\n[ext]: src/extension.rs\n"
        out = MOD.transform_markdown(src, "README.md", "index.md", self.root, errors)
        self.assertEqual(errors, [])
        self.assertEqual(
            out,
            f"[inst]: getting-started/install.md\n[ext]: {MOD.REPO_BLOB_BASE}/src/extension.rs\n",
        )

    def test_reports_broken_relative_link(self) -> None:
        errors: list[str] = []
        MOD.transform_markdown("[bad](does-not-exist.md)\n", "README.md", "index.md", self.root, errors)
        self.assertEqual(len(errors), 1)
        self.assertIn("broken relative link", errors[0])

    def test_repo_docs_map_matches_zensical_nav(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        errors: list[str] = []
        MOD.verify_nav_sync(repo_root, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
