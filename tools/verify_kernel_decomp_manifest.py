#!/usr/bin/env python3
"""Validate the static GitHub manifest for kernel decompilation files.

This checks manifest structure and internal consistency only. It does not fetch
Git objects, verify blob contents, validate decompiler output, or establish
runtime behavior.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "details" / "kernel-decomp" / "MANIFEST.csv"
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


def validate_manifest(path: Path) -> tuple[int, Counter[str]]:
    """Validate all rows and return the row count and per-group counts."""
    if not path.is_file():
        raise ValueError(f"manifest does not exist: {path}")

    seen_paths: set[str] = set()
    group_counts: Counter[str] = Counter()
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

    if row_count == 0:
        raise ValueError("manifest contains no data rows")
    return row_count, group_counts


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
        count, groups = validate_manifest(args.manifest)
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
