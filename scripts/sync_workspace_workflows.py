#!/usr/bin/env python3
"""Synchronize workflows/ into .agents/workflows/ using regular file copies.

This script mirrors every file under ``workflows/<name>/`` into
``.agents/workflows/<name>/`` using ``shutil.copyfile`` so workspace discovery
works across tools without symlinks.

Usage:
    python3 -B scripts/sync_workspace_workflows.py --sync
    python3 -B scripts/sync_workspace_workflows.py --check
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import sys

IGNORED_DIR_NAMES = frozenset({"__pycache__"})
IGNORED_SUFFIXES = frozenset({".pyc", ".pyo", ".pyd"})


def find_symlinks(root: Path) -> list[Path]:
  """Return all symlink paths at or beneath ``root`` without following links."""
  found: list[Path] = []
  if root.is_symlink():
    found.append(root)
    return found
  if not root.exists():
    return found

  def _walk(directory: Path) -> None:
    with os.scandir(directory) as entries:
      for entry in sorted(entries, key=lambda e: e.name):
        entry_path = Path(entry.path)
        if entry.is_symlink():
          found.append(entry_path)
        elif entry.is_dir(follow_symlinks=False):
          _walk(entry_path)

  if root.is_dir():
    _walk(root)
  return found


def _collect_files(
    root: Path,
    *,
    ignore_bytecode: bool,
) -> dict[Path, Path]:
  """Collect relative-path -> absolute-path mapping of regular files."""
  files: dict[Path, Path] = {}
  if not root.exists() or not root.is_dir():
    return files

  def _walk(directory: Path) -> None:
    with os.scandir(directory) as entries:
      for entry in sorted(entries, key=lambda e: e.name):
        entry_path = Path(entry.path)
        if entry.is_symlink():
          continue
        if entry.is_dir(follow_symlinks=False):
          if ignore_bytecode and entry.name in IGNORED_DIR_NAMES:
            continue
          _walk(entry_path)
        elif entry.is_file(follow_symlinks=False):
          if ignore_bytecode and entry_path.suffix in IGNORED_SUFFIXES:
            continue
          files[entry_path.relative_to(root)] = entry_path

  _walk(root)
  return files


def _collect_dirs(
    root: Path,
    *,
    ignore_bytecode: bool,
) -> set[Path]:
  """Collect relative paths of all subdirectories beneath ``root``."""
  dirs: set[Path] = set()
  if not root.exists() or not root.is_dir():
    return dirs

  def _walk(directory: Path) -> None:
    with os.scandir(directory) as entries:
      for entry in sorted(entries, key=lambda e: e.name):
        entry_path = Path(entry.path)
        if entry.is_symlink():
          continue
        if entry.is_dir(follow_symlinks=False):
          if ignore_bytecode and entry.name in IGNORED_DIR_NAMES:
            continue
          dirs.add(entry_path.relative_to(root))
          _walk(entry_path)

  _walk(root)
  return dirs


def _prune_empty_dirs(root: Path) -> None:
  """Remove empty subdirectories beneath ``root`` bottom-up."""
  if not root.exists() or not root.is_dir():
    return
  for dirpath, _, _ in os.walk(root, topdown=False, followlinks=False):
    current = Path(dirpath)
    if current == root:
      continue
    try:
      current.rmdir()
    except OSError:
      pass


def _validate_roots(repo_root: Path) -> tuple[Path, Path, list[str]]:
  """Validate workflow source and mirror roots for symlinks and containment."""
  resolved_repo = repo_root.resolve()
  agents_dir = resolved_repo / ".agents"
  source_root = resolved_repo / "workflows"
  dest_root = agents_dir / "workflows"
  errors: list[str] = []

  if agents_dir.is_symlink():
    errors.append("Symlink forbidden: .agents")
  for tree in (source_root, dest_root):
    for link in find_symlinks(tree):
      rel = link.relative_to(resolved_repo)
      errors.append(f"Symlink forbidden: {rel}")

  resolved_src = source_root.resolve()
  resolved_dst = dest_root.resolve()
  if not resolved_dst.is_relative_to(resolved_repo):
    errors.append(
        f"Mirror directory escapes repository root: {resolved_dst}"
    )
  if resolved_dst == resolved_src:
    errors.append(
        f"Mirror directory must not alias source directory: {resolved_dst}"
    )
  return source_root, dest_root, errors


def check_workflows(repo_root: Path) -> list[str]:
  """Verify that ``.agents/workflows`` is a byte-identical non-symlink mirror."""
  source_root, dest_root, errors = _validate_roots(repo_root)

  if not source_root.exists() or not source_root.is_dir():
    errors.append(f"Missing source directory: {source_root}")
    return errors

  if not dest_root.exists() or not dest_root.is_dir():
    errors.append(f"Missing mirror directory: {dest_root}")
    return errors

  if errors:
    return errors

  src_files = _collect_files(source_root, ignore_bytecode=True)
  dst_files = _collect_files(dest_root, ignore_bytecode=False)
  src_dirs = _collect_dirs(source_root, ignore_bytecode=True)
  dst_dirs = _collect_dirs(dest_root, ignore_bytecode=False)

  if not src_files:
    errors.append("No workflow files found under workflows/")
    return errors

  for rel_dir in sorted(dst_dirs - src_dirs):
    errors.append(
        f"Extra directory in mirror: .agents/workflows/{rel_dir.as_posix()}"
    )

  for rel in sorted(src_files.keys() - dst_files.keys()):
    errors.append(f"Missing mirrored file: .agents/workflows/{rel.as_posix()}")

  for rel in sorted(dst_files.keys() - src_files.keys()):
    errors.append(f"Extra file in mirror: .agents/workflows/{rel.as_posix()}")

  for rel in sorted(src_files.keys() & dst_files.keys()):
    src_bytes = src_files[rel].read_bytes()
    dst_bytes = dst_files[rel].read_bytes()
    if src_bytes != dst_bytes:
      errors.append(
          f"Content drift detected: .agents/workflows/{rel.as_posix()}"
      )

  return errors


def sync_workflows(repo_root: Path) -> list[str]:
  """Mirror ``workflows/`` into ``.agents/workflows/`` using ``shutil.copyfile``."""
  source_root, dest_root, errors = _validate_roots(repo_root)
  if errors:
    raise RuntimeError("; ".join(errors))

  if not source_root.exists() or not source_root.is_dir():
    raise RuntimeError(f"Source directory not found: {source_root}")

  src_files = _collect_files(source_root, ignore_bytecode=True)
  if not src_files:
    raise RuntimeError(f"No workflow files found under: {source_root}")

  dest_root.mkdir(parents=True, exist_ok=True)
  dst_files = _collect_files(dest_root, ignore_bytecode=False)

  for extra_rel in sorted(dst_files.keys() - src_files.keys()):
    dst_files[extra_rel].unlink()
  _prune_empty_dirs(dest_root)

  copied: list[str] = []
  for rel in sorted(src_files.keys()):
    src_path = src_files[rel]
    dst_path = dest_root / rel
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if dst_path.is_symlink():
      raise RuntimeError(
          f"Refusing to overwrite symlink: {dst_path.relative_to(repo_root.resolve())}"
      )
    shutil.copyfile(src_path, dst_path)
    copied.append(rel.as_posix())

  return copied


def build_parser() -> argparse.ArgumentParser:
  """Create the CLI argument parser."""
  parser = argparse.ArgumentParser(
      description=(
          "Mirror workflows/ into .agents/workflows/ using regular file copies."
      )
  )
  mode = parser.add_mutually_exclusive_group()
  mode.add_argument(
      "--sync",
      action="store_true",
      help="Copy workflows/ into .agents/workflows/ (default).",
  )
  mode.add_argument(
      "--check",
      action="store_true",
      help="Exit non-zero if .agents/workflows/ differs or contains symlinks.",
  )
  parser.add_argument(
      "--repo-root",
      type=Path,
      default=Path(__file__).resolve().parent.parent,
      help="Repository root containing workflows/ and .agents/workflows/.",
  )
  return parser


def main(argv: list[str] | None = None) -> int:
  """CLI entry point."""
  parser = build_parser()
  parsed = parser.parse_args(argv)
  repo_root = parsed.repo_root.resolve()

  try:
    if parsed.check:
      issues = check_workflows(repo_root)
      if issues:
        for issue in issues:
          print(f"ERROR: {issue}", file=sys.stderr)
        return 1
      print("OK: .agents/workflows/ matches workflows/ with 0 symlinks.")
      return 0

    copied = sync_workflows(repo_root)
    post_issues = check_workflows(repo_root)
    if post_issues:
      for issue in post_issues:
        print(f"ERROR: {issue}", file=sys.stderr)
      return 1
  except (RuntimeError, OSError) as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    return 1

  print(
      f"Synced {len(copied)} file(s) from workflows/ to .agents/workflows/ "
      "(0 symlinks)."
  )
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
