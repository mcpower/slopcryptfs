from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

ANCESTOR_TAG_PATTERNS = ("v[0-9]*-slop[0-9]*", "v[0-9]*")


def run_git(root: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=root,
            check=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        return result.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def get_git_short_hash(root: Path) -> str:
    short_hash = run_git(root, "rev-parse", "--short=8", "HEAD")
    if short_hash and re.fullmatch(r"[0-9a-fA-F]+", short_hash):
        return short_hash
    return "nogit"


def normalize_tag_version(tag: str) -> str | None:
    tag = tag.strip()
    if not re.fullmatch(r"v[0-9]+[A-Za-z0-9._+-]*", tag):
        return None
    return tag[1:]


def get_ci_tag_version() -> str | None:
    ref = os.environ.get("GITHUB_REF", "").strip()
    ref_type = os.environ.get("GITHUB_REF_TYPE", "").strip()
    ref_name = os.environ.get("GITHUB_REF_NAME", "").strip()
    if ref_type == "tag" and ref_name:
        return normalize_tag_version(ref_name)
    if ref.startswith("refs/tags/"):
        return normalize_tag_version(ref[len("refs/tags/") :])
    return None


def slop_rank_key(ver: str) -> tuple[int, int]:
    m = re.search(r"-slop([0-9]+)(?:$|[._+-])", ver)
    if m:
        return (1, int(m.group(1)))
    return (0, 0)


def pick_best_tag_at(root: Path, rev: str, pattern: str) -> str | None:
    raw = run_git(
        root,
        "-c",
        "versionsort.suffix=-",
        "tag",
        "--list",
        "--points-at",
        rev,
        "--sort=-v:refname",
        "--",
        pattern,
    )
    if not raw:
        return None

    candidates: list[str] = []
    for line in raw.splitlines():
        ver = normalize_tag_version(line)
        if ver:
            candidates.append(ver)

    if not candidates:
        return None

    # Python's sort is stable, so ties keep git's -v:refname order while a
    # higher monotonic -slopN suffix wins even across an upstream rollback tag.
    candidates.sort(key=slop_rank_key, reverse=True)
    return candidates[0]


def describe_ancestor_tag_version(root: Path, pattern: str) -> str | None:
    described = run_git(
        root,
        "describe",
        "--tags",
        "--match",
        pattern,
        "--exclude",
        "*/*",
        "--long",
        "HEAD",
    )
    if not described:
        return None
    m = re.fullmatch(r"(.+)-([0-9]+)-g[0-9a-fA-F]+", described)
    if not m:
        return None

    base_tag = m.group(1)
    distance = int(m.group(2))

    # Re-resolve all matching tags on the matched ancestor commit so annotated
    # vs. lightweight priority or ref iteration order in git describe cannot
    # hide a higher-ranked tag on the same commit.
    base_ver = pick_best_tag_at(root, f"refs/tags/{base_tag}^{{commit}}", pattern)
    if not base_ver:
        base_ver = normalize_tag_version(base_tag)
    if not base_ver:
        return None

    return base_ver if distance == 0 else f"{base_ver}+{distance}"


def get_base_display_version(root: Path, fallback_version: str) -> str:
    ci_ver = get_ci_tag_version()
    if ci_ver:
        return ci_ver

    # Check exact tags on HEAD before walking ancestors so an exact non-slop
    # tag on HEAD is not shadowed by an older -slop ancestor.
    exact_ver = pick_best_tag_at(root, "HEAD", "v[0-9]*")
    if exact_ver:
        return exact_ver

    for pattern in ANCESTOR_TAG_PATTERNS:
        git_ver = describe_ancestor_tag_version(root, pattern)
        if git_ver:
            return git_ver

    return fallback_version


def get_display_version(root: Path, fallback_version: str) -> str:
    version = get_base_display_version(root, fallback_version)
    # Match `git describe --dirty` (tracked changes only) without taking
    # .git/index.lock during parallel MSBuild runs.
    if run_git(
        root, "--no-optional-locks", "status", "--porcelain", "--untracked-files=no"
    ):
        return f"{version}-dirty"
    return version


def write_if_changed(out_header: Path, content: str) -> None:
    content_bytes = content.encode("utf-8")
    try:
        if out_header.read_bytes() == content_bytes:
            return
    except OSError:
        pass
    out_header.parent.mkdir(parents=True, exist_ok=True)
    out_header.write_bytes(content_bytes)


def main() -> int:
    root = Path(__file__).resolve().parent.parent

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--out",
        type=Path,
        default=root / "VersionGenerated.h",
        help="Path to write VersionGenerated.h",
    )
    args = parser.parse_args()

    version_txt = root / "version.txt"
    version_str = version_txt.read_text(encoding="ascii").strip()

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", version_str):
        print(f"Invalid version format in {version_txt}: {version_str}", file=sys.stderr)
        return 1

    comma_version = version_str.replace(".", ",")
    git_hash = get_git_short_hash(root)
    display_version = get_display_version(root, version_str)

    content = f"""#pragma once

#define VER_FILEVERSION {comma_version}
#define VER_PRODUCTVERSION {comma_version}

#define VER_FILEVERSION_STR "{version_str}"
#define VER_PRODUCTVERSION_STR "{display_version} ({git_hash})"
"""

    write_if_changed(args.out, content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
