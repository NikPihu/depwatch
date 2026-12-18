#!/usr/bin/env python3
"""depwatch: flag risky dependencies in a project, using only the Python standard library.

Reads requirements*.txt, pyproject.toml and package.json files and reports packages that are
lookalikes of popular ones, contain hidden characters, look abandoned or deprecated, or are
pinned to versions with known vulnerabilities.
"""
import json
import os
import re
import tomllib
from dataclasses import dataclass

# Folders that hold installed or generated code, not the project's own dependency lists.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", ".tox",
             "dist", "build", ".mypy_cache", ".pytest_cache"}


@dataclass
class Dep:
    name: str
    ecosystem: str      # "PyPI" or "npm"
    version: str | None  # exact pinned version, or None when only a range is given
    source: str         # where it was declared, e.g. "requirements.txt:4"


class ManifestError(Exception):
    """A dependency file that exists but cannot be read; reported to the user instead of crashing."""


# PEP 508: name, optional [extras], then version specifiers and ;markers. The name class is
# deliberately loose (anything up to a delimiter) so names with hidden Unicode still get through
# to the checks instead of being silently dropped by a strict ASCII pattern.
REQ_LINE = re.compile(r"^([^\s\[\]<>=!~;@#,()]+)\s*(\[[^\]]*\])?\s*(.*)$")
PIN = re.compile(r"(?<![<>!~])===?\s*([^\s,;*]+)(?!\S*\*)")
NPM_EXACT = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:[-+][\w.]+)?)$")
NPM_ALIAS = re.compile(r"^npm:(@?[^@]+)(?:@(.*))?$")


def parse_requirement(text, source):
    """Parse one PEP 508 requirement string. Returns None for things not installed from the registry."""
    text = text.strip()
    if not text or "://" in text or text.startswith((".", "/", "\\")):
        return None  # URLs and local paths: not a registry name, nothing to look up
    match = REQ_LINE.match(text)
    if not match:
        raise ManifestError(f"{source}: cannot read requirement {text!r}")
    spec = match.group(3).split(";", 1)[0]
    if spec.lstrip().startswith("@"):
        return None  # "name @ https://..." direct reference
    pin = PIN.search(spec)
    return Dep(match.group(1), "PyPI", pin.group(1) if pin else None, source)


def parse_requirements(path, seen=None):
    """Parse a pip requirements file, following -r includes (once each, so cycles cannot loop)."""
    seen = set() if seen is None else seen
    if os.path.realpath(path) in seen:
        return []
    seen.add(os.path.realpath(path))
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except (OSError, UnicodeDecodeError) as e:
        raise ManifestError(f"{path}: cannot read file ({e.__class__.__name__})") from e
    deps, pending, start = [], "", 0
    for number, raw in enumerate(lines, 1):
        start = start if pending else number
        if raw.rstrip().endswith("\\"):  # backslash continues the requirement on the next line
            pending += raw.rstrip()[:-1] + " "
            continue
        line, pending = re.sub(r"(^|\s)#.*", "", pending + raw).strip(), ""
        include = re.match(r"(?:-r|--requirement)[=\s]*(\S+)", line)
        if include:
            deps += parse_requirements(os.path.join(os.path.dirname(path), include.group(1)), seen)
        elif line and not line.startswith("-"):  # other options (-c, -i, --hash...) name no package
            dep = parse_requirement(line, f"{path}:{start}")
            deps += [dep] if dep else []
    return deps


def parse_pyproject(path):
    """Dependencies from PEP 621 [project], PEP 735 [dependency-groups] and Poetry tables."""
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ManifestError(f"{path}: not valid TOML ({e})") from e
    project = data.get("project", {})
    reqs = list(project.get("dependencies", []))
    for group in [*project.get("optional-dependencies", {}).values(), *data.get("dependency-groups", {}).values()]:
        reqs += group
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    reqs += [name for name in poetry if name.lower() != "python"]
    deps = [parse_requirement(r, path) for r in reqs if isinstance(r, str)]  # skip {include-group = ...}
    return [d for d in deps if d]


def parse_package_json(path):
    """Dependencies from every section of package.json. npm aliases are resolved to the real package."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ManifestError(f"{path}: not valid JSON ({e})") from e
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        table = data.get(section) if isinstance(data, dict) else None
        if not isinstance(table, dict):
            continue
        for name, spec in table.items():
            spec = str(spec).strip()
            # "x": "npm:y@1.0" installs package y under the name x, so y is what must be checked.
            alias = NPM_ALIAS.match(spec)
            if alias:
                name, spec = alias.group(1), alias.group(2) or ""
            elif re.match(r"^(file:|link:|workspace:|git|github:|https?:)", spec) or "/" in spec:
                continue  # not from the npm registry
            exact = NPM_EXACT.match(spec)
            deps.append(Dep(name, "npm", exact.group(1) if exact else None, f"{path} ({section})"))
    return deps


PARSERS = {"package.json": parse_package_json, "pyproject.toml": parse_pyproject}


def find_manifests(root):
    """Yield (path, parser) for every dependency file under root, skipping installed-code folders."""
    if os.path.isfile(root):
        name = os.path.basename(root)
        yield root, PARSERS.get(name, parse_requirements)
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name in PARSERS:
                yield os.path.join(folder, name), PARSERS[name]
            elif re.fullmatch(r"requirements.*\.(txt|in)", name):
                yield os.path.join(folder, name), parse_requirements
