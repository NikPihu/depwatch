#!/usr/bin/env python3
"""depwatch: flag risky dependencies in a project, using only the Python standard library.

Reads requirements*.txt, pyproject.toml and package.json files and reports packages that are
lookalikes of popular ones, contain hidden characters, look abandoned or deprecated, or are
pinned to versions with known vulnerabilities.
"""
import hashlib
import json
import os
import re
import time
import tomllib
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

VERSION = "0.1.0"
# ecosyste.ms rejects anonymous clients; a descriptive agent with a project URL is what it asks for.
USER_AGENT = f"depwatch/{VERSION} (+https://github.com/NikPihu/depwatch)"
PYPI_TOP = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
# npm is ranked by how many packages depend on it directly, not by downloads: download charts are
# topped by transitive helpers (semver, ms) that nobody types, and missed cross-env, the target of
# the 2017 "crossenv" typosquat. Direct dependents measure which names people actually type.
NPM_TOP = ("https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages"
           "?sort=dependent_packages_count&order=desc&per_page=1000&page={}")
TOP_SIZE = {"PyPI": 5000, "npm": 2000}  # npm pages are slow (15-30 s each), so fewer are fetched
DAY = 86400
# Cyrillic and Greek letters drawn identically to Latin ones. Unicode normalisation (NFKC) does not
# map these to Latin, which is why attackers use them, so they are listed here explicitly.
HOMOGLYPHS = str.maketrans("аеорсхуіјѕԁһӏοαν", "aeopcxyijsdhloav")
# Spelled out in both cases on purpose: with re.IGNORECASE, [a-z] also matches the Kelvin sign (U+212A)
# and the long s (U+017F), which would let exactly the characters we hunt for pass as normal letters.
NAME_CHARS = re.compile(r"[A-Za-z0-9._@/-]")
# Prefixes and suffixes that squatters bolt onto a popular name ("requests-python", "node-lodash").
AFFIXES = re.compile(r"^(python-|py-|node-)|(-python|-py|-js|-node)$")

# Folders that hold installed or generated code, not the project's own dependency lists.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", ".tox",
             "dist", "build", ".mypy_cache", ".pytest_cache"}


@dataclass
class Dep:
    name: str
    ecosystem: str      # "PyPI" or "npm"
    version: str | None  # exact pinned version, or None when only a range is given
    source: str         # where it was declared, e.g. "requirements.txt:4"


@dataclass
class Finding:
    dep: Dep
    severity: str  # "high", "medium" or "low"
    check: str     # which check raised it, e.g. "lookalike"
    message: str
    fix: str


class ManifestError(Exception):
    """A dependency file that exists but cannot be read; reported to the user instead of crashing."""


class NetworkError(Exception):
    """Data could not be fetched and no cached copy exists; the affected check is reported as skipped."""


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


class Fetcher:
    """JSON over HTTP with an on-disk cache. When the network fails, an expired copy is used and
    `stale` is set so the report can say so, instead of silently claiming everything is fine."""

    def __init__(self, cache_dir, offline=False):
        self.cache_dir, self.offline, self.stale = cache_dir, offline, False

    def get(self, url, max_age, shape=lambda data: data, body=None):
        """Return shape(response) for url; only the shaped result is cached, which keeps the cache small."""
        key = hashlib.sha256(f"{url} {json.dumps(body)}".encode()).hexdigest()[:32]
        path = os.path.join(self.cache_dir, key + ".json")
        fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age
        if not fresh and not self.offline:
            try:
                data = self.download(url, body)
                result = None if data is None else shape(data)
                os.makedirs(self.cache_dir, exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(result, f)
                return result
            except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
                pass  # network down, server error or unexpected format: fall back to the cache below
        if not os.path.exists(path):
            raise NetworkError(url)
        self.stale = self.stale or not fresh
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def download(url, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data, {"User-Agent": USER_AGENT, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None  # "no such package" is a real answer, cached like any other
            raise


def normalize(name, ecosystem):
    """PEP 503: PyPI ignores case and treats runs of -, _ and . as the same. npm names are lowercase."""
    return re.sub(r"[-_.]+", "-", name.lower()) if ecosystem == "PyPI" else name.lower()


def popular(fetcher, ecosystem):
    """Popular package names mapped to rank (0 = most popular), in rank order."""
    if ecosystem == "PyPI":
        names = fetcher.get(PYPI_TOP, 7 * DAY, lambda data: [row["project"] for row in data["rows"]])
    else:
        names = [name for page in range(1, TOP_SIZE["npm"] // 1000 + 1)
                 for name in fetcher.get(NPM_TOP.format(page), 7 * DAY, lambda data: [p["name"] for p in data])]
    ranks = {}
    for rank, name in enumerate(names[:TOP_SIZE[ecosystem]]):
        ranks.setdefault(normalize(name, ecosystem), rank)
    return ranks


def edit_distance(a, b, limit):
    """Damerau-Levenshtein distance: typos, missing letters and swapped neighbours each count as one.
    Gives up early and returns limit + 1 once the answer is known to exceed limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    before, prev = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        row = [i]
        for j, cb in enumerate(b, 1):
            cost = min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cost = min(cost, before[j - 2] + 1)
            row.append(cost)
        if min(row) > limit:
            return limit + 1
        before, prev = prev, row
    return prev[-1]


def check_hidden(dep):
    """Flag names with characters registries would never show you plainly: other scripts, invisibles."""
    odd = [c for c in dep.name if not NAME_CHARS.fullmatch(c)]
    if not odd:
        return []
    listed = ", ".join(f"U+{ord(c):04X} {unicodedata.name(c, 'UNNAMED')}" for c in dict.fromkeys(odd))
    shown = "".join(c for c in unicodedata.normalize("NFKC", dep.name).translate(HOMOGLYPHS) if NAME_CHARS.match(c))
    return [Finding(dep, "high", "hidden-characters", f"name contains {listed}; it reads as \"{shown}\"",
                    f"retype the name by hand as \"{shown}\" and confirm that is the package you meant")]


def check_lookalike(dep, ranks):
    """Flag names a typo or a separator away from a much more popular package (typosquatting)."""
    name = normalize(dep.name, dep.ecosystem)
    if name in ranks or not ranks:
        return []
    squashed, stem = re.sub(r"[-_.]", "", name), AFFIXES.sub("", name)
    for target, rank in ranks.items():  # most popular first, so the first match is the likeliest intent
        limit = 2 if len(target) >= 9 else 1
        typos = edit_distance(name, target, limit) if len(target) >= 4 else limit + 1  # "six" ~ "sax"...
        if typos <= limit or re.sub(r"[-_.]", "", target) == squashed or stem == target:
            how = f"{typos} typo{'s' * (typos > 1)} away from" if typos <= limit else "a variant of"
            return [Finding(dep, "medium", "lookalike",
                            f"\"{dep.name}\" is {how} \"{target}\" (#{rank + 1} most popular on {dep.ecosystem})",
                            f"if you meant \"{target}\", fix the name; if not, add \"{dep.name}\" to .depwatch-ignore")]
    return []
