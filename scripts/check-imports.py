#!/usr/bin/env python3
"""Enforce odin-http's acyclic package import boundaries.

The v2 layout is:

    http        root package (pure sans-I/O, WASM-safe)
    server      imports http only
    client      imports http only
    openssl     imports http only
    websocket   imports http + server only
    router      imports http + server only
    middleware  imports http + server only
    static      imports http + server only
    multipart   imports http + server only

Every `.odin` file in those library packages is parsed for import statements. Violations are
printed as `path:line: message` and make the script exit non-zero.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SUBPACKAGES = (
    "server",
    "client",
    "openssl",
    "websocket",
    "router",
    "middleware",
    "static",
    "multipart",
)

# Canonical package name -> package directory.
PKG_DIRS = {"http": ROOT, **{name: ROOT / name for name in SUBPACKAGES}}
DIR_TO_PKG = {path.resolve(): name for name, path in PKG_DIRS.items()}

# The root package must stay free of I/O, networking, filesystem, posix and zlib.
ROOT_FORBIDDEN = frozenset({
    "core:nbio",
    "core:net",
    "core:os",
    "core:sys/posix",
    "vendor:zlib",
})

# Extra non-repo imports that are forbidden in specific packages.
PACKAGE_FORBIDDEN = {
    "server": frozenset({"vendor:zlib"}),
}

# Repo packages each package is allowed to import. `http` is the root package (`..`), `server` is
# `../server`.
REPO_ALLOWED = {
    "http": frozenset(),
    "server": frozenset({"http"}),
    "client": frozenset({"http"}),
    "openssl": frozenset({"http"}),
    "websocket": frozenset({"http", "server"}),
    "router": frozenset({"http", "server"}),
    "middleware": frozenset({"http", "server"}),
    "static": frozenset({"http", "server"}),
    "multipart": frozenset({"http", "server"}),
}

IMPORT_LINE_RE = re.compile(
    r'^[ \t]*import[ \t]+(?:([A-Za-z_][A-Za-z0-9_]*|_|\.)[ \t]+)?"([^"\n]*)"'
)
IMPORT_BLOCK_START_RE = re.compile(r'^[ \t]*import[ \t]*\(')
QUOTED_RE = re.compile(r'"([^"\n]*)"')


def strip_comments(text: str) -> str:
    """Remove // and nested /* */ comments, preserving newlines (and line numbers)."""
    out: list[str] = []
    i = 0
    n = len(text)
    state = "code"
    depth = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line"
                i += 2
            elif c == "/" and nxt == "*":
                state = "block"
                depth = 1
                i += 2
            elif c == '"':
                state = "string"
                out.append(c)
                i += 1
            elif c == "`":
                state = "raw"
                out.append(c)
                i += 1
            else:
                out.append(c)
                i += 1
        elif state == "line":
            if c == "\n":
                out.append("\n")
                state = "code"
            i += 1
        elif state == "block":
            if c == "/" and nxt == "*":
                depth += 1
                i += 2
            elif c == "*" and nxt == "/":
                depth -= 1
                i += 2
                if depth == 0:
                    state = "code"
            else:
                if c == "\n":
                    out.append("\n")
                i += 1
        elif state == "string":
            out.append(c)
            i += 1
            if c == "\\":
                if i < n:
                    out.append(text[i])
                    i += 1
            elif c == '"':
                state = "code"
        else:  # raw string
            out.append(c)
            i += 1
            if c == "`":
                state = "code"
    return "".join(out)


def parse_imports(path: Path) -> list[tuple[int, str]]:
    """Return `(line, import_path)` for every import in an Odin file."""
    text = strip_comments(path.read_text(encoding="utf-8"))
    imports: list[tuple[int, str]] = []
    in_block = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if in_block:
            for match in QUOTED_RE.finditer(line):
                imports.append((lineno, match.group(1)))
            if ")" in line:
                in_block = False
            continue

        match = IMPORT_LINE_RE.match(line)
        if match:
            imports.append((lineno, match.group(2)))
            continue

        if IMPORT_BLOCK_START_RE.match(line):
            in_block = True
            for quoted in QUOTED_RE.finditer(line):
                imports.append((lineno, quoted.group(1)))
            if ")" in line:
                in_block = False
    return imports


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def resolve_repo_import(imp: str, source: Path) -> str | None:
    """Map an import to a repo package name, or None when it is external.

    Returns `"http"` for the root package, the subpackage directory name, or
    `"repo:<relative path>"` for any other path inside the repository.
    """
    if imp.startswith("."):
        target = (source.parent / imp).resolve()
    elif imp.startswith("odin-http/"):
        target = (ROOT / imp[len("odin-http/"):]).resolve()
    elif imp in PKG_DIRS:
        return "http" if imp == "http" else imp
    elif imp.startswith("http/"):
        target = (ROOT / imp[len("http/"):]).resolve()
    elif ":" not in imp and "/" not in imp:
        # Odin also allows a plain relative path to a sibling directory.
        candidate = (source.parent / imp).resolve()
        if not is_within(candidate, ROOT):
            return None
        target = candidate
    else:
        return None

    if target == ROOT:
        return "http"
    if target in DIR_TO_PKG:
        return DIR_TO_PKG[target]
    if is_within(target, ROOT):
        return "repo:" + target.relative_to(ROOT).as_posix()
    return None


def library_files() -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for path in sorted(ROOT.glob("*.odin")):
        files.append(("http", path))
    for package in SUBPACKAGES:
        for path in sorted((ROOT / package).glob("*.odin")):
            files.append((package, path))
    return files


def check_file(package: str, path: Path) -> list[str]:
    violations: list[str] = []
    allowed_repo = REPO_ALLOWED[package]
    forbidden = ROOT_FORBIDDEN if package == "http" else PACKAGE_FORBIDDEN.get(package, frozenset())

    if package == "http":
        repo_rule = "root http package (sans-I/O, WASM-safe) must not import any repo package"
    else:
        allowed_names = " and ".join(f'"{name}"' for name in sorted(allowed_repo))
        repo_rule = f'package {package} may only import {allowed_names} from this repo'

    rel = path.relative_to(ROOT).as_posix()
    for lineno, imp in parse_imports(path):
        if imp in forbidden:
            violations.append(
                f'{rel}:{lineno}: forbidden import "{imp}" in package {package}'
                + (" (root http is sans-I/O and WASM-safe)" if package == "http" else "")
            )
            continue

        target = resolve_repo_import(imp, path)
        if target is None:
            continue
        if target not in allowed_repo:
            violations.append(
                f'{rel}:{lineno}: forbidden import "{imp}" ({repo_rule}; resolves to {target})'
            )
    return violations


def main() -> int:
    files = library_files()
    if not files:
        print("check-imports: no library .odin files found", file=sys.stderr)
        return 1

    violations: list[str] = []
    for package, path in files:
        violations.extend(check_file(package, path))

    if violations:
        for violation in violations:
            print(violation, file=sys.stderr)
        print(f"check-imports: {len(violations)} violation(s)", file=sys.stderr)
        return 1

    print(f"check-imports: {len(files)} files, all import boundaries respected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
