#!/usr/bin/env python3
"""Validate the static GitHub manifest for kernel decompilation files.

Checks manifest structure and internal consistency, then cross-checks every
row against the repository tree (``git ls-tree HEAD`` blob IDs and sizes, plus
the working-tree ``.c`` corpus). The tree cross-check fails closed: if git or
the corpus is unavailable, validation raises instead of skipping. It does not
validate decompiler output or establish runtime behavior.
"""

from __future__ import annotations

import argparse
import csv
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "details" / "kernel-decomp" / "MANIFEST.csv"
CORPUS_DIR = "details/kernel-decomp"
EXPECTED_HEADER = ["path", "group", "filename", "size_bytes", "git_blob_sha"]
ALLOWED_GROUPS = {
    "decomp",
    "decomp_ioctl",
    "decomp_ipmi",
    "decomp_reach",
    "decomp_syscalls_new",
    "decomp_syscalls_p10a",
    "decomp_syscalls_p10b",
}
GIT_BLOB_ID = re.compile(r"^[0-9a-f]{40}$")


def _parse_manifest(path: Path) -> tuple[int, Counter[str], list[dict]]:
    """Parse and structurally validate all rows; return count, groups, rows."""
    if not path.is_file():
        raise ValueError(f"manifest does not exist: {path}")

    seen_paths: set[str] = set()
    group_counts: Counter[str] = Counter()
    rows: list[dict] = []
    row_count = 0

    with path.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != EXPECTED_HEADER:
            raise ValueError(
                f"unexpected CSV header: {reader.fieldnames!r}; "
                f"expected {EXPECTED_HEADER!r}"
            )

        for line_number, row in enumerate(reader, start=2):
            row_count += 1
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"line {line_number}: malformed CSV row")

            repo_path = row["path"]
            parts = Path(repo_path).parts
            group = row["group"]
            filename = row["filename"]

            if repo_path in seen_paths:
                raise ValueError(f"line {line_number}: duplicate path {repo_path!r}")
            seen_paths.add(repo_path)

            if (
                len(parts) != 4
                or parts[0] != "details"
                or parts[1] != "kernel-decomp"
                or parts[2] not in ALLOWED_GROUPS
                or ".." in parts
            ):
                raise ValueError(f"line {line_number}: path outside expected corpus: {repo_path!r}")
            if group != parts[2]:
                raise ValueError(f"line {line_number}: group does not match path: {repo_path!r}")
            if filename != parts[3] or not filename.endswith(".c"):
                raise ValueError(f"line {line_number}: filename mismatch or non-C file: {repo_path!r}")

            try:
                size = int(row["size_bytes"])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"line {line_number}: invalid size_bytes") from exc
            if size < 0:
                raise ValueError(f"line {line_number}: negative size_bytes")

            if not GIT_BLOB_ID.fullmatch(row["git_blob_sha"]):
                raise ValueError(f"line {line_number}: invalid Git blob object ID")

            group_counts[group] += 1
            rows.append(
                {
                    "line": line_number,
                    "path": repo_path,
                    "group": group,
                    "filename": filename,
                    "size": size,
                    "sha": row["git_blob_sha"],
                }
            )

    if row_count == 0:
        raise ValueError("manifest contains no data rows")
    return row_count, group_counts, rows


def validate_manifest(path: Path) -> tuple[int, Counter[str]]:
    """Structurally validate the manifest; return row count and group counts."""
    count, groups, _rows = _parse_manifest(path)
    return count, groups


def _load_tree_c_files(root: Path) -> dict[str, tuple[str, int]]:
    """Return {path: (blob_sha, size)} for .c blobs in HEAD under the corpus.

    Fails closed (ValueError) if git is unavailable, the tree listing fails,
    or it yields no corpus files.
    """
    git = shutil.which("git")
    if git is None:
        raise ValueError("tree cross-check failed closed: git executable not found on PATH")
    proc = subprocess.run(
        [git, "-C", str(root), "ls-tree", "-rz", "-l", "HEAD", "--", f"{CORPUS_DIR}/"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit {proc.returncode}"
        raise ValueError(
            f"tree cross-check failed closed: git ls-tree failed for {root}: {detail}"
        )

    tree: dict[str, tuple[str, int]] = {}
    for entry in proc.stdout.split("\0"):
        if not entry:
            continue
        meta, tab, repo_path = entry.partition("\t")
        fields = meta.split()
        if not tab or len(fields) != 4 or fields[1] != "blob" or not repo_path.endswith(".c"):
            continue
        if fields[3] == "-":
            raise ValueError(
                f"tree cross-check failed closed: no blob size for {repo_path!r} in git tree"
            )
        tree[repo_path] = (fields[2], int(fields[3]))
    if not tree:
        raise ValueError(
            f"tree cross-check failed closed: no .c files under {CORPUS_DIR}/ in git tree at {root}"
        )
    return tree


def _load_worktree_c_files(root: Path) -> set[str]:
    """Return repo-relative paths of .c files in the working-tree corpus dirs."""
    found: set[str] = set()
    for group in sorted(ALLOWED_GROUPS):
        corpus_dir = root / CORPUS_DIR / group
        if not corpus_dir.is_dir():
            raise ValueError(
                f"tree cross-check failed closed: corpus directory missing: {corpus_dir}"
            )
        for candidate in corpus_dir.glob("*.c"):
            found.add(candidate.relative_to(root).as_posix())
    return found


def _preview(paths: list[str]) -> str:
    shown = ", ".join(repr(p) for p in paths[:3])
    suffix = f" (+{len(paths) - 3} more)" if len(paths) > 3 else ""
    return shown + suffix


def validate_manifest_against_tree(
    path: Path, root: Path | None = None
) -> tuple[int, Counter[str]]:
    """Structurally validate, then authenticate every row against the repo tree.

    Each manifest row's path must exist in ``git ls-tree HEAD`` with matching
    blob size and blob SHA, and the manifest path set must exactly match both
    the committed-tree and working-tree .c corpus (completeness). Any failure,
    including git being unavailable, raises ValueError (fail closed).
    """
    repo_root = Path(root).resolve() if root is not None else ROOT
    count, groups, rows = _parse_manifest(path)
    tree = _load_tree_c_files(repo_root)
    worktree = _load_worktree_c_files(repo_root)

    for row in rows:
        repo_path = row["path"]
        if repo_path not in tree:
            raise ValueError(
                f"line {row['line']}: path not in git tree: {repo_path!r}"
            )
        tree_sha, tree_size = tree[repo_path]
        if row["size"] != tree_size:
            raise ValueError(
                f"line {row['line']}: size mismatch for {repo_path!r}: "
                f"manifest {row['size']} != tree {tree_size}"
            )
        if row["sha"] != tree_sha:
            raise ValueError(
                f"line {row['line']}: git blob SHA mismatch for {repo_path!r}: "
                f"manifest {row['sha']} != tree {tree_sha}"
            )

    manifest_paths = {row["path"] for row in rows}
    missing_from_manifest = sorted(set(tree) - manifest_paths)
    if missing_from_manifest:
        raise ValueError(
            f"manifest incomplete: {len(missing_from_manifest)} .c file(s) in git tree "
            f"not in manifest: {_preview(missing_from_manifest)}"
        )
    extra_in_worktree = sorted(worktree - manifest_paths)
    if extra_in_worktree:
        raise ValueError(
            f"manifest incomplete: {len(extra_in_worktree)} .c file(s) in working tree "
            f"not in manifest: {_preview(extra_in_worktree)}"
        )
    missing_from_worktree = sorted(manifest_paths - worktree)
    if missing_from_worktree:
        raise ValueError(
            f"manifest lists {len(missing_from_worktree)} .c file(s) absent from "
            f"working tree: {_preview(missing_from_worktree)}"
        )
    return count, groups


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="path to MANIFEST.csv (default: details/kernel-decomp/MANIFEST.csv)",
    )
    args = parser.parse_args(argv)

    try:
        count, groups = validate_manifest_against_tree(args.manifest)
    except (OSError, ValueError) as exc:
        print(f"manifest validation failed: {exc}", file=sys.stderr)
        return 1

    print(f"Validated {count} entries across {len(groups)} groups.")
    for group, group_count in sorted(groups.items()):
        print(f"{group}: {group_count}")
    print("Note: Git blob IDs are identifiers, not signatures or proof of provenance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
