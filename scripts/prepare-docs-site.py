#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Stage repository Markdown files into a Zensical docs_dir.

Tempest keeps its canonical documentation in root-level files, docs/, and
component directories. This script copies those files into a build-time staging
directory without duplicating them in Git, rewriting relative links so:
  - links between published Markdown pages resolve inside the generated site;
  - links to non-doc repository files (Rust sources, configs, OpenAPI, LICENSE)
    resolve to the canonical GitHub repository URL.
"""

from __future__ import annotations

import argparse
import os
import posixpath
import re
import shutil
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

REPO_BLOB_BASE = "https://github.com/PhonePe/Tempest/blob/main"
REPO_TREE_BASE = "https://github.com/PhonePe/Tempest/tree/main"

# Mapping from repo-relative source Markdown path -> staged docs_dir path.
DOCS_MAP: dict[str, str] = {
    "README.md": "index.md",
    "INSTALL.md": "getting-started/install.md",
    "docs/guides/TEST_RUN.md": "getting-started/test-run.md",
    "demo/l2-flat/README.md": "getting-started/l2-demo.md",
    "docs/README.md": "getting-started/doc-map.md",
    "DEPLOYMENT.md": "operations/deployment.md",
    "docs/guides/TEMPEST_GO_LIVE.md": "operations/go-live.md",
    "UPGRADING.md": "operations/upgrading.md",
    "deploy/container/README.md": "operations/containers.md",
    "deploy/container/https/README.md": "operations/https.md",
    "salt/README.md": "operations/salt.md",
    "grafana/README.md": "operations/grafana.md",
    "docs/guides/PROVISIONING_HTTP_INTEGRATION.md": "guides/provisioning-http.md",
    "docs/guides/deletion.md": "guides/deletion.md",
    "docs/guides/tftp-client-policy-testing.md": "guides/tftp-client-policy.md",
    "docs/FIRMWARE_COMPATIBILITY.md": "guides/firmware-compatibility.md",
    "EXTENSIONS.md": "extending/extensions.md",
    "crates/tempest-control-client/README.md": "extending/control-client.md",
    "QUALITY.md": "project/quality.md",
    "SECURITY.md": "project/security.md",
    "SUPPORT.md": "project/support.md",
    "CONTRIBUTING.md": "project/contributing.md",
    "RELEASE.md": "project/release.md",
    "GOVERNANCE.md": "project/governance.md",
    "CODE_OF_CONDUCT.md": "project/code-of-conduct.md",
    "CHANGELOG.md": "project/changelog.md",
}

FENCE_RE = re.compile(r"^([ \t]*)(`{3,}|~{3,})")
REF_LINK_RE = re.compile(r"^([ \t]*\[[^\]]+\]:[ \t]*)(\S+)(.*)$")


def rewrite_target(
    raw_target: str,
    src_rel: str,
    dst_rel: str,
    repo_root: Path,
    errors: list[str],
) -> str:
    """Rewrite one Markdown link destination."""
    # Separate optional title suffix in inline links: `path "title"`.
    parts = raw_target.split(None, 1)
    url = parts[0]
    suffix = f" {parts[1]}" if len(parts) > 1 else ""

    angle_wrapped = url.startswith("<") and url.endswith(">")
    inner = url[1:-1] if angle_wrapped else url

    parsed = urlsplit(inner)
    if parsed.scheme or parsed.netloc or not parsed.path:
        return raw_target

    src_dir = posixpath.dirname(src_rel)
    joined = posixpath.normpath(posixpath.join(src_dir, parsed.path))
    if joined == ".":
        joined = ""

    if joined.startswith("../") or joined == "..":
        errors.append(f"{src_rel}: link escapes repository root: {inner}")
        return raw_target

    if joined in DOCS_MAP:
        target_dst = DOCS_MAP[joined]
        dst_dir = posixpath.dirname(dst_rel)
        rel_path = posixpath.relpath(target_dst, dst_dir or ".")
        new_url = urlunsplit(("", "", rel_path, parsed.query, parsed.fragment))
    else:
        fs_target = repo_root / joined
        if not fs_target.exists():
            errors.append(f"{src_rel}: broken relative link: {inner} (resolved to {joined})")
            return raw_target
        base = REPO_TREE_BASE if fs_target.is_dir() else REPO_BLOB_BASE
        repo_url = f"{base}/{joined}" if joined else base
        new_url = urlunsplit(urlsplit(repo_url)._replace(query=parsed.query, fragment=parsed.fragment))

    if angle_wrapped:
        new_url = f"<{new_url}>"
    return f"{new_url}{suffix}"


def _consume_code_span(line: str, pos: int) -> int:
    """Return index past the inline code span starting at pos (or past the opening ticks)."""
    length = len(line)
    tick_end = pos
    while tick_end < length and line[tick_end] == "`":
        tick_end += 1
    ticks = line[pos:tick_end]
    close = line.find(ticks, tick_end)
    if close != -1:
        return close + len(ticks)
    return tick_end


def _find_closing_bracket(line: str, open_pos: int) -> int:
    """Find matching ']' for '[' at open_pos, respecting inline code and nesting."""
    length = len(line)
    depth = 0
    pos = open_pos
    while pos < length:
        ch = line[pos]
        if ch == "\\" and pos + 1 < length:
            pos += 2
            continue
        if ch == "`":
            pos = _consume_code_span(line, pos)
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return -1


def _find_closing_paren(line: str, open_pos: int) -> int:
    """Find matching ')' for '(' at open_pos, respecting balanced parens and quotes."""
    length = len(line)
    depth = 0
    in_quote = ""
    pos = open_pos
    while pos < length:
        ch = line[pos]
        if ch == "\\" and pos + 1 < length:
            pos += 2
            continue
        if in_quote:
            if ch == in_quote:
                in_quote = ""
        elif ch in ('"', "'"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return -1


def rewrite_line_outside_inline_code(
    line: str,
    src_rel: str,
    dst_rel: str,
    repo_root: Path,
    errors: list[str],
) -> str:
    """Rewrite inline Markdown links on a single line, skipping inline code spans."""
    out: list[str] = []
    pos = 0
    length = len(line)
    while pos < length:
        ch = line[pos]
        if ch == "`":
            end = _consume_code_span(line, pos)
            out.append(line[pos:end])
            pos = end
            continue
        if ch == "[" or (ch == "!" and pos + 1 < length and line[pos + 1] == "["):
            bracket_start = pos + 1 if ch == "!" else pos
            bracket_end = _find_closing_bracket(line, bracket_start)
            if bracket_end != -1 and bracket_end + 1 < length and line[bracket_end + 1] == "(":
                paren_end = _find_closing_paren(line, bracket_end + 1)
                if paren_end != -1:
                    raw_target = line[bracket_end + 2 : paren_end].strip()
                    rewritten = rewrite_target(raw_target, src_rel, dst_rel, repo_root, errors)
                    out.append(line[pos : bracket_end + 1])
                    out.append(f"({rewritten})")
                    pos = paren_end + 1
                    continue
        out.append(ch)
        pos += 1
    return "".join(out)


def transform_markdown(
    content: str,
    src_rel: str,
    dst_rel: str,
    repo_root: Path,
    errors: list[str],
) -> str:
    """Rewrite relative links in a Markdown document outside fenced code blocks."""
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in content.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        fence_match = FENCE_RE.match(stripped)
        if fence_match:
            marker = fence_match.group(2)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and stripped.strip() == marker:
                in_fence = False
            out_lines.append(line)
            continue

        if in_fence:
            out_lines.append(line)
            continue

        ref_match = REF_LINK_RE.match(stripped)
        if ref_match:
            eol = line[len(stripped) :]
            rewritten = rewrite_target(ref_match.group(2), src_rel, dst_rel, repo_root, errors)
            out_lines.append(f"{ref_match.group(1)}{rewritten}{ref_match.group(3)}{eol}")
            continue

        out_lines.append(rewrite_line_outside_inline_code(line, src_rel, dst_rel, repo_root, errors))

    return "".join(out_lines)


def _collect_nav_paths(nav_obj: object) -> set[str]:
    """Recursively collect Markdown paths referenced in zensical.toml nav."""
    paths: set[str] = set()
    if isinstance(nav_obj, str):
        paths.add(nav_obj)
    elif isinstance(nav_obj, list):
        for item in nav_obj:
            paths.update(_collect_nav_paths(item))
    elif isinstance(nav_obj, dict):
        for value in nav_obj.values():
            paths.update(_collect_nav_paths(value))
    return paths


def verify_nav_sync(repo_root: Path, errors: list[str]) -> None:
    """Ensure zensical.toml nav entries match DOCS_MAP exactly."""
    config_path = repo_root / "zensical.toml"
    if not config_path.is_file():
        return
    with config_path.open("rb") as fh:
        config = tomllib.load(fh)
    nav_paths = _collect_nav_paths(config.get("project", {}).get("nav", []))
    staged_paths = set(DOCS_MAP.values())
    for missing in sorted(nav_paths - staged_paths):
        errors.append(f"zensical.toml nav references unstaged page: {missing}")
    for orphan in sorted(staged_paths - nav_paths):
        errors.append(f"DOCS_MAP stages page missing from zensical.toml nav: {orphan}")


def stage_docs(repo_root: Path, out_dir: Path) -> int:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    errors: list[str] = []
    verify_nav_sync(repo_root, errors)
    for src_rel, dst_rel in DOCS_MAP.items():
        src_path = repo_root / src_rel
        if not src_path.is_file():
            errors.append(f"missing source document: {src_rel}")
            continue
        dst_path = out_dir / dst_rel
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        content = src_path.read_text(encoding="utf-8")
        transformed = transform_markdown(content, src_rel, dst_rel, repo_root, errors)
        dst_path.write_text(transformed, encoding="utf-8")

    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1

    print(f"Staged {len(DOCS_MAP)} Markdown documents into {os.path.relpath(out_dir, repo_root)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the Tempest repository root.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output staging directory (defaults to <repo-root>/.tmp/docs-site/docs).",
    )
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()
    out_dir = (args.out_dir or (repo_root / ".tmp" / "docs-site" / "docs")).resolve()
    return stage_docs(repo_root, out_dir)


if __name__ == "__main__":
    raise SystemExit(main())
