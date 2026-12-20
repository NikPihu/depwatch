#!/usr/bin/env python3
"""depwatch: flag risky dependencies in a project, using only the Python standard library.

Reads requirements*.txt, pyproject.toml, package.json and lock files and reports packages that are lookalikes
of popular ones, hide unusual characters, do not exist, are withdrawn, deprecated or unmaintained, or
are pinned to versions with known vulnerabilities or malware reports.
"""
import argparse, hashlib, http.client, json, os, pathlib, re, sys, time, tomllib, unicodedata
import urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone

VERSION = "1.0.0"
# Registries are asked to identify clients; a descriptive agent with a project URL is the convention.
HEADERS = {"User-Agent": f"depwatch/{VERSION} (+https://github.com/NikPihu/depwatch)"}
# Data files shipped next to this script: popularity snapshots and Unicode's lookalike table (data/README.md).
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
OSV_BATCH, OSV_PAGE = "https://api.osv.dev/v1/querybatch", "https://osv.dev/vulnerability/"
DAY, STALE_YEARS, SEVERITIES, TOP = 86400, 2, ("low", "medium", "high"), {"PyPI": 5000, "npm": 5000}
OLD = f"{datetime.now(timezone.utc).year - 3}"  # first release before this year: an established project
# Spelled out in both cases on purpose: with re.IGNORECASE, [a-z] also matches the Kelvin sign (U+212A)
# and the long s (U+017F), which would let exactly the characters we hunt for pass as normal letters.
NAME_CHARS = re.compile(r"[A-Za-z0-9._@/-]")
# Characters dropped when comparing names "without separators": also @ and /, so that an unscoped
# "babelcli" or "cicada-render" is matched to the scoped "@babel/cli" or "@cicada/render".
SEPARATORS = re.compile(r"[-_.@/]")
UNSCOPE = re.compile(r"^@([^/]+)/")
# Row and column of each key on a QWERTY keyboard, to tell a slip of the finger from a different word.
KEYS = {c: (r, k) for r, row in enumerate("1234567890 qwertyuiop asdfghjkl zxcvbnm".split()) for k, c in enumerate(row)}
# Prefixes and suffixes that squatters bolt onto a popular name ("requests-python", "jquery.js", "axios-http").
AFFIXES = re.compile(r"^(python-|py-|node-)|(-python|-py|-js|-node|\.js|js|-http|-dev)$")
# Folders that hold installed or generated code, not the project's own dependency lists.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", ".tox", "dist", "build"}
# PEP 508: name, optional [extras], then version specifiers and ;markers. The name class is
# deliberately loose (anything up to a delimiter) so names with hidden Unicode still reach the
# checks instead of being silently dropped by a strict ASCII pattern.
REQ_LINE = re.compile(r"^([^\s\[\]<>=!~;@#,()]+)\s*(\[[^\]]*\])?\s*(.*)$")
PIN = re.compile(r"(?<![<>!~])===?\s*([^\s,;*]+)(?!\S*\*)")  # "==1.2" or "===1.2", but not "==1.*"
NPM_EXACT = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:[-+][\w.]+)?)$")
NPM_ALIAS = re.compile(r"^npm:(@?[^@]+)(?:@(.*))?$")


@dataclass(frozen=True)  # hashable, so the same declaration found twice collapses to one
class Dep:
    name: str
    ecosystem: str       # "PyPI" or "npm"
    version: str | None  # exact pinned version, or None when only a range is given
    source: str          # where it was declared, e.g. "requirements.txt:4"


@dataclass
class Finding:
    dep: Dep
    severity: str  # one of SEVERITIES
    check: str     # which check raised it, e.g. "lookalike"
    message: str   # what is wrong and why it matters
    fix: str       # what to do about it


class ManifestError(Exception):
    """A dependency file that exists but cannot be read; reported to the user instead of crashing."""


class NetworkError(Exception):
    """Data could not be fetched and no cached copy exists; the affected check is reported as skipped."""


def read(path, loader, kind):
    """Read and decode a dependency file, turning every way it can fail into one clear ManifestError.
    UTF-16 with a byte-order mark is what Windows PowerShell writes for `pip freeze > requirements.txt`."""
    try:
        raw = pathlib.Path(path).read_bytes()
        return loader(raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"))
    except (OSError, ValueError) as e:  # decoding, JSON and TOML errors are all ValueErrors
        raise ManifestError(f"{path}: not readable as {kind} ({e})") from e


def parse_requirement(text, source):
    """Parse one PEP 508 requirement. Returns None for things not installed from the registry."""
    if not text or "://" in text or text.startswith((".", "/", "\\")):
        return None  # URLs, local paths and "name @ https://..." references: no registry name to look up
    if not (match := REQ_LINE.match(text)):
        raise ManifestError(f"{source}: cannot read requirement {text!r}")
    pin = PIN.search(match.group(3).split(";", 1)[0])  # an exact pin before any ;environment marker
    return Dep(match.group(1), "PyPI", pin and pin.group(1), source)


def parse_requirements(path, seen=frozenset()):
    """Parse a pip requirements file, following -r includes (never into a file already being read,
    so include cycles end)."""
    if (real := os.path.realpath(path)) in seen:
        return []
    if len(seen) > 50:  # found by the red-team pass: 1,500 chained files hung the folder walk
        raise ManifestError(f"{path}: -r includes nested more than 50 deep")
    deps, pending, start = [], "", 0
    for number, raw in enumerate(read(path, str.splitlines, "text"), 1):
        start = start if pending else number
        if raw.rstrip().endswith("\\"):  # a trailing backslash continues the requirement on the next line
            pending += raw.rstrip()[:-1] + " "
            continue
        line, pending = re.sub(r"(^|\s)#.*", "", pending + raw).strip(), ""
        if include := re.match(r"(?:-r|--requirement)[=\s]*(\S+)", line):
            deps += parse_requirements(os.path.join(os.path.dirname(path), include.group(1)), seen | {real})
        elif line.startswith("--extra-index-url"):  # recorded as a pseudo-dependency, reported by scan()
            deps.append(Dep("--extra-index-url", "pip", None, f"{path}:{start}"))
        elif line and not line.startswith("-"):  # other options (-c, -i, --hash...) name no package
            deps += filter(None, [parse_requirement(line, f"{path}:{start}")])
    return deps


def parse_pyproject(path):
    """PEP 621 [project] with optional groups, PEP 735 [dependency-groups] and Poetry dependencies."""
    data = read(path, tomllib.loads, "TOML")
    project = data.get("project", {})
    reqs = [*project.get("dependencies", []), *sum(project.get("optional-dependencies", {}).values(), []),
            *sum(data.get("dependency-groups", {}).values(), [])]
    reqs += [n for n in data.get("tool", {}).get("poetry", {}).get("dependencies", {}) if n.lower() != "python"]
    # isinstance skips PEP 735 {include-group = ...} tables, which name no package
    return [d for r in reqs if isinstance(r, str) and (d := parse_requirement(r.strip(), path))]


def parse_package_json(path):
    """Every dependency section of package.json; npm aliases resolve to the package really installed."""
    data, deps = read(path, json.loads, "JSON"), []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        table = data.get(section) if isinstance(data, dict) else None
        for name, spec in table.items() if isinstance(table, dict) else []:
            spec = str(spec).strip()
            if alias := NPM_ALIAS.match(spec):  # "x": "npm:y@1.0" installs package y under the name x
                name, spec = alias.group(1), alias.group(2) or ""
            elif re.match(r"(file|link|workspace|catalog|git|github|https?):|git\+", spec) or "/" in spec:
                continue  # a path, git host or URL, or a version set in pnpm-workspace.yaml (catalog:)
            exact = NPM_EXACT.match(spec)
            deps.append(Dep(name, "npm", exact and exact.group(1), f"{path} ({section})"))
    return deps


def parse_npm_lock(path):
    """Every package npm actually installed (lockfile v2/v3), with its exact version: the dependencies of
    your dependencies, where event-stream's malicious flatmap-stream hid in 2018. Linked workspace
    folders are skipped; the same name and version installed in several places is reported once."""
    packages = data.get("packages") if isinstance(data := read(path, json.loads, "JSON"), dict) else None
    return [Dep(key.rsplit("node_modules/", 1)[1], "npm", meta["version"], f"{path} (installed)")
            for key, meta in (packages.items() if isinstance(packages, dict) else [])
            if "node_modules/" in key and isinstance(meta, dict) and isinstance(meta.get("version"), str)]


def parse_python_lock(path):
    """Every package pinned in poetry.lock or uv.lock ([[package]] tables with a name and an exact version),
    the Python counterpart of package-lock.json. Packages from a folder, git, a URL or Poetry's private
    indexes have no public registry entry to look up and are skipped, as is the project itself."""
    packages = read(path, tomllib.loads, "TOML").get("package", [])
    # Where each package came from: Poetry writes no source for PyPI and a [package.source] table for git,
    # folders, URLs and private indexes; uv writes source = {registry = ...}, {git = ...}, {editable = "."}...
    return [Dep(p["name"], "PyPI", p["version"], f"{path} (installed)") for p in packages if isinstance(p, dict)
            and all(isinstance(p.get(k), str) for k in ("name", "version"))
            and isinstance(src := p.get("source", {}), dict) and (not src or "registry" in src)]


PARSERS = {"package.json": parse_package_json, "pyproject.toml": parse_pyproject, "package-lock.json": parse_npm_lock,
           "poetry.lock": parse_python_lock, "uv.lock": parse_python_lock}


def find_manifests(root):
    """(path, parser) for each dependency file under root, skipping folders of installed code."""
    if os.path.isfile(root):
        return [(root, PARSERS.get(os.path.basename(root), parse_requirements))]
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        found += [(os.path.normpath(os.path.join(folder, n)), PARSERS.get(n, parse_requirements))
                  for n in sorted(files) if n in PARSERS or re.fullmatch(r"requirements.*\.(txt|in)", n)]
    return found


class Fetcher:
    """JSON over HTTP with an on-disk cache. When the network fails an expired copy is used and `stale`
    is set, so the report says so instead of silently claiming that everything is fine."""

    def __init__(self, cache_dir, offline=False):
        self.cache_dir, self.offline, self.stale = cache_dir, offline, False

    def get(self, url, max_age, shape=lambda data: data, body=None):
        """Return shape(response); only the shaped result is cached, which keeps the cache small."""
        path = os.path.join(self.cache_dir, hashlib.sha256(f"{url} {body}".encode()).hexdigest()[:32] + ".json")
        fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age
        if not fresh and not self.offline:
            try:
                result = None if (data := download(url, body)) is None else shape(data)
                os.makedirs(self.cache_dir, exist_ok=True)
                pathlib.Path(path).write_text(json.dumps(result), encoding="utf-8")
                return result
            except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, KeyError, TypeError):
                pass  # network down, cut-off response, server error or unexpected format: use the cache
        try:
            result = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):  # no cached copy, or a corrupted one: the same as no data
            raise NetworkError(url) from None
        self.stale = self.stale or not fresh
        return result


def download(url, body=None):
    """One HTTPS request for JSON; a 404 ("no such package") is an answer, returned as None and cached."""
    request = urllib.request.Request(url, body and json.dumps(body).encode(), HEADERS)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise


def normalize(name, ecosystem):
    """PEP 503: PyPI ignores case and treats runs of -, _ and . as the same. npm names are lowercase."""
    return re.sub(r"[-_.]+", "-", name.lower()) if ecosystem == "PyPI" else name.lower()


def popular(ecosystem):
    """The TOP[ecosystem] most popular names, from the snapshot in data/ (one name per line, in rank order).
    Shipped rather than downloaded: works offline, and the first run does not wait a minute for npm."""
    with open(os.path.join(DATA, f"popular-{ecosystem.lower()}.txt"), encoding="utf-8") as f:
        return Popular(f.read().split()[:TOP[ecosystem]], ecosystem)


def deletions(word):
    """word plus every string made from it by deleting one character."""
    return {word} | {word[:i] + word[i + 1:] for i in range(len(word))}


class Popular(dict):
    """Popular names mapped to rank (0 = most popular), plus a typo index in the style of SymSpell
    (Garbe, 2012): each name with one character deleted, and with separators removed, points back to the
    name. Two names one typo apart always share such a key, so a check costs a few dictionary lookups
    instead of a comparison with every popular name."""

    def __init__(self, names, ecosystem):
        super().__init__((normalize(name, ecosystem), rank) for rank, name in enumerate(names))
        self.index = {}
        for name, key in ((n, k) for n in self for k in deletions(n) | {SEPARATORS.sub("", n)}):
            self.index.setdefault(key, set()).add(name)


def one_typo(a, b):
    """True if b is a with exactly one wrong, missing, extra or swapped letter (edit distance 1 with swaps).
    Linear: skip the shared start, then the rest must match after one of those four edits."""
    i = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return a != b and (a[i + 1:] in (b[i + 1:], b[i:]) or a[i:] == b[i + 1:] or a[i:i + 2] == b[i + 1::-1][:2] and
                       len(a) == len(b) and a[i + 2:] == b[i + 2:])


def lookalikes(path=os.path.join(DATA, "confusables.txt")):
    """Unicode's official table of lookalike characters (UTS #39, shipped as the data file confusables.txt),
    as a str.translate table from each non-ASCII character to the text it imitates. Normalisation (NFKC)
    alone leaves Cyrillic, Greek, Cherokee and other lookalikes as they are."""
    if not os.path.exists(path):
        return {}  # depwatch.py copied without data/: odd characters are still caught, just read back less well
    rows = [line.split("#")[0].split(";") for line in pathlib.Path(path).read_text(encoding="utf-8-sig").splitlines()]
    return {int(r[0], 16): "".join(chr(int(h, 16)) for h in r[1].split())
            for r in rows if len(r) > 2 and int(r[0], 16) > 127}


LOOKALIKES = lookalikes()


def near(a, b):
    """True for neighbouring keys or two vowels: the letter swaps people actually make by accident."""
    (r1, c1), (r2, c2) = KEYS.get(a, (9, 9)), KEYS.get(b, (-9, -9))
    return a in "aeiou" and b in "aeiou" or abs(r1 - r2) <= 1 and abs(c1 - c2) <= 1


def check_hidden(dep):
    """Flag names with characters a registry name never needs: other scripts, invisible characters."""
    odd = dict.fromkeys(c for c in dep.name if not NAME_CHARS.fullmatch(c))
    listed = ", ".join(f"U+{ord(c):04X} {unicodedata.name(c, 'UNNAMED')}" for c in odd)
    # NFKC first (fullwidth and styled letters become plain ones), then Unicode's lookalike table for the
    # rest, twice, because some entries point at another non-ASCII character. The other order turns a
    # fullwidth "m" into "rn", which UTS #39 lists as its lookalike.
    readable = unicodedata.normalize("NFKC", dep.name).translate(LOOKALIKES).translate(LOOKALIKES).lower()
    shown = "".join(c for c in readable if NAME_CHARS.match(c))
    return [Finding(dep, "high", "hidden-characters", f"name contains {listed}; it reads as \"{shown}\"",
                    f"retype the name by hand as \"{shown}\" and confirm that is the package you meant")] if odd else []


def check_lookalike(dep, ranks, facts=None):
    """Flag names a typo, a separator or an affix away from a more popular package (typosquatting).
    With registry facts, a name with 10+ releases over 3+ years is reported as low: squats are deleted
    or abandoned within weeks, so a long history means a real project (TypoSmart, Jiang et al., 2025)."""
    name = normalize(dep.name, dep.ecosystem)
    if name in ranks or len(name) > 214:  # npm's own limit; longer names would make the index quadratic
        return []
    squashed, stem = SEPARATORS.sub("", name), AFFIXES.sub("", name)
    candidates = {t for key in deletions(name) | {squashed} for t in ranks.index.get(key, ())} | ({stem} & ranks.keys())
    for target in sorted(candidates, key=ranks.get):  # most popular first: the likeliest intent
        # One typo only, for names of 5+ letters, never in the first letter: measured on the benchmark,
        # two typos or shorter names ("pipx" ~ "pipex") doubled false alarms for ~1% more catches, and
        # people rarely mistype a first letter while unrelated real names often differ there (yaql ~ yarl).
        diff = [(a, b) for a, b in zip(name, target) if a != b] if len(name) == len(target) else []
        slip = len(diff) != 1 or near(*diff[0])  # one wrong letter must be a neighbouring key (or vowel)
        typo = len(target) >= 5 and name[0] == target[0] and slip and one_typo(name, target)
        # "x-y" <-> "@x/y" is how projects move into an npm scope (babel-traverse -> @babel/traverse).
        moved = UNSCOPE.sub(r"\1-", name) == UNSCOPE.sub(r"\1-", target)
        if typo or SEPARATORS.sub("", target) == squashed and not moved or stem == target:
            how, rank = "1 typo away from" if typo else "a variant of", ranks[target] + 1
            message = f"\"{dep.name}\" is {how} \"{target}\" (#{rank} most popular on {dep.ecosystem})"
            # ISO dates compare as text; a missing date ("~") sorts after every year, so it never counts as old.
            if old := isinstance(facts, dict) and len(facts["versions"]) >= 10 and (facts.get("first") or "~") < OLD:
                message += f", but it has {len(facts['versions'])} releases since {facts['first'][:4]}"
            return [Finding(dep, "low" if old else "medium", "lookalike", message,
                            f"fix it if you meant \"{target}\"; else --ignore it")]
    return []


def pypi_facts(data):
    """Reduce PyPI's JSON API answer to what check_health needs."""
    releases, classifiers = data["releases"], data["info"].get("classifiers") or []
    times = [f["upload_time_iso_8601"] for files in releases.values() for f in files]
    return {"versions": list(releases), "first": min(times, default=None), "last": max(times, default=None),
            "withdrawn": {v: files[0]["yanked_reason"] or "yanked" for v, files in releases.items()
                          if files and all(f["yanked"] for f in files)},
            "deprecated": "Development Status :: 7 - Inactive" in classifiers and "marked as inactive"}


def npm_facts(data):
    """Reduce an npm registry document to the same shape. Unpublished packages have no versions."""
    versions, latest = data.get("versions", {}), data.get("dist-tags", {}).get("latest")
    times = [t for v, t in data.get("time", {}).items() if v in versions]
    return {"versions": list(versions), "first": min(times, default=None), "last": max(times, default=None),
            "withdrawn": {v: meta["deprecated"] for v, meta in versions.items() if meta.get("deprecated")},
            "deprecated": versions.get(latest, {}).get("deprecated")}


def registry_facts(name, ecosystem, fetcher):
    """Versions, withdrawn versions and last release of one package; None if it does not exist.
    PyPI quarantines suspected malware so that it cannot be installed, which shows up here as missing."""
    if ecosystem == "npm":
        return fetcher.get(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}", DAY, npm_facts)
    return fetcher.get(f"https://pypi.org/pypi/{urllib.parse.quote(normalize(name, ecosystem))}/json", DAY, pypi_facts)


def check_health(dep, facts, now):
    """Flag packages that do not exist, were withdrawn or deprecated, or have stopped releasing."""
    if not facts or not facts["versions"]:
        return [Finding(dep, "high", "missing", f"not published on {dep.ecosystem}: anyone can register this name "
                        "and the next install runs their code", "fix the name; if it is internal, reserve it publicly")]
    found, withdrawn = [], facts["withdrawn"].get(dep.version)
    if withdrawn:
        found.append(Finding(dep, "high" if dep.ecosystem == "PyPI" else "medium", "withdrawn",
                             f"version {dep.version} was withdrawn: {withdrawn}", "move to a version still supported"))
    elif facts["deprecated"]:
        found.append(Finding(dep, "medium", "deprecated", f"deprecated: {facts['deprecated']}", "use its replacement"))
    last = facts["last"] and datetime.fromisoformat(facts["last"].replace("Z", "+00:00"))
    if last and (years := (now - last).days // 365) >= STALE_YEARS:
        found.append(Finding(dep, "low", "unmaintained", f"no release for {years} years (last {last:%Y-%m-%d})",
                             "check it is still maintained; abandoned packages get taken over (event-stream, 2018)"))
    return found


def whole_package(vuln_id, fetcher):
    """True when an OSV malware report covers every version ("introduced": "0" and nothing after): a fake
    package. Hijacked releases of a real package (axios 1.14.1, debug 4.4.2) are listed one by one instead."""
    events = lambda v: [r["events"] for a in v.get("affected", []) for r in a.get("ranges", [])]
    return [{"introduced": "0"}] in (fetcher.get(f"https://api.osv.dev/v1/vulns/{vuln_id}", DAY, events) or [])


def check_vulns(deps, fetcher):
    """Ask OSV.dev about every dependency in one batch request. Pinned versions are checked for both
    vulnerabilities and malware; without a version, OSV returns advisories for any version, of which only
    reports of a wholly malicious package apply (found by the field test: every project using axios
    was flagged for two hijacked axios releases it might never install)."""
    found, ids_only = [], lambda r: [[v["id"] for v in x.get("vulns", [])] for x in r["results"]]
    queries = [{"package": {"name": normalize(d.name, d.ecosystem), "ecosystem": d.ecosystem},
                **({"version": d.version} if d.version else {})} for d in deps]
    results = [ids for start in range(0, len(queries), 1000)  # OSV takes at most 1,000 queries per batch
               for ids in fetcher.get(OSV_BATCH, DAY, ids_only, {"queries": queries[start:start + 1000]})]
    for d, all_ids in zip(deps, results):
        ids = all_ids if d.version else [i for i in all_ids if i.startswith("MAL-") and whole_package(i, fetcher)]
        # "MAL-" is OSV's prefix for malicious-package reports.
        if malware := [i for i in ids if i.startswith("MAL-")]:
            found.append(Finding(d, "high", "malware", f"OSV reports this package as malicious: {malware[0]}",
                                 f"remove it and check every machine that installed it; see {OSV_PAGE}{malware[0]}"))
        elif ids:
            # One flaw is often filed twice (GHSA and PYSEC), so these are advisories, not distinct flaws.
            found.append(Finding(d, "high", "vulnerable", f"version {d.version} is named in {len(ids)} OSV advisor"
                                 f"{'ies' if len(ids) > 1 else 'y'}: {', '.join(ids[:3])}{' ...' * (len(ids) > 3)}",
                                 f"upgrade; see {OSV_PAGE}{ids[0]}"))
    return found


def scan(root, fetcher, ignore=frozenset()):
    """Run every check on every dependency file under root."""
    deps, problems, skipped, findings, files = [], [], set(), [], find_manifests(root)
    for path, parser in files:
        try:
            deps += parser(path)
        except (ManifestError, RecursionError) as e:  # RecursionError: -r chains or JSON nested 1,000+ deep
            problems.append(str(e) if isinstance(e, ManifestError) else f"{path}: nested too deeply to read")
    # dict.fromkeys drops repeats: a file reached both by -r and by the folder walk is read twice.
    # --ignore follows PyPI's rules for both ecosystems: case and separators do not matter.
    deps = [d for d in dict.fromkeys(deps) if normalize(d.name, "PyPI") not in {normalize(i, "PyPI") for i in ignore}]
    # pip takes the highest version found on ANY index, so a public package named like a private one wins:
    # dependency confusion (Birsan, 2021), and how PyTorch nightly got a fake "torchtriton" in Dec 2022.
    findings += [Finding(d, "high", "dependency-confusion", "pip mixes this index with PyPI; the highest version wins",
                         "use one --index-url that proxies PyPI") for d in deps if d.ecosystem == "pip"]
    deps = [d for d in deps if d.ecosystem != "pip"]

    def safely(skipped_check, fallback, fetch, *args):
        """Fetch data for one check; if it cannot be fetched, record which check was skipped instead."""
        try:
            return fetch(*args)
        except (NetworkError, OSError):  # OSError: a data file is missing
            skipped.add(skipped_check)
            return fallback
    ranks = {eco: safely(f"lookalike check for {eco} (data/popular-{eco.lower()}.txt missing)", Popular([], eco),
                         popular, eco) for eco in {d.ecosystem for d in deps}}
    hidden = {d: check_hidden(d) for d in deps}  # a disguised name is reported once, not again as missing
    # Packages only in a lockfile were chosen by other maintainers, not typed by you, and can number in
    # the thousands: they get the hidden-character and OSV checks, but no lookalike or registry calls.
    direct = [d for d in deps if not hidden[d] and not d.source.endswith("(installed)")]
    findings += sum(hidden.values(), [])
    clean, now = [d for d in deps if not hidden[d]], datetime.now(timezone.utc)
    with ThreadPoolExecutor(max_workers=8) as pool:  # one registry call per package dominates run time
        facts = list(pool.map(lambda d: safely(f"health check for some {d.ecosystem} packages (registry unreachable)",
                                               NetworkError, registry_facts, d.name, d.ecosystem, fetcher), direct))
    findings += [f for d, fact in zip(direct, facts) for f in check_lookalike(d, ranks[d.ecosystem], fact)]
    findings += [f for d, fact in zip(direct, facts) if fact is not NetworkError for f in check_health(d, fact, now)]
    findings += safely("vulnerability check (OSV.dev unreachable)", [], check_vulns, clean, fetcher)
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.dep.source, f.dep.name))
    return deps, findings, problems, sorted(skipped), files


def report(deps, findings, problems, skipped, files, stale):
    """Plain-text report, most severe first; every finding says what is wrong and what to do."""
    names, count, unpinned = len({(d.name, d.ecosystem) for d in deps}), len(findings), sum(not d.version for d in deps)
    lines = [f"depwatch {VERSION}: {names} packages in {len(files)} files, {count} finding{'s' * (count != 1)}", ""]
    for f in findings:
        # Escape non-ASCII so a disguised name shows where the odd character sits (r\u0435quests).
        name = f.dep.name.encode("ascii", "backslashreplace").decode() + (f"=={f.dep.version}" if f.dep.version else "")
        lines += [f"{f.severity.upper():<7} {name} ({f.dep.ecosystem})  {f.dep.source}",
                  f"        {f.check}: {f.message}", f"        fix: {f.fix}", ""]
    notes = [f"could not read {p}" for p in problems] + [f"not checked: {s}" for s in skipped]
    notes += ["some results come from an expired cache because the network was unavailable"] * stale
    notes += [f"{unpinned} unpinned packages were not checked for vulnerabilities (pin or lock them)"] * bool(unpinned)
    return "\n".join(lines + [f"note: {n}" for n in notes])


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depwatch", description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", default=".", help="project folder or one dependency file (default: .)")
    parser.add_argument("--ignore", action="append", default=[], metavar="NAME", help="trust a package (repeatable)")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium", help="exit 1 at this severity or above")
    parser.add_argument("--offline", action="store_true", help="use only cached data, never the network")
    args = parser.parse_args(argv)
    fetcher = Fetcher(os.environ.get("DEPWATCH_CACHE") or os.path.expanduser("~/.cache/depwatch"), args.offline)
    deps, findings, problems, skipped, files = scan(args.path, fetcher, args.ignore)
    if not files:
        parser.error(f"no requirements*.txt, pyproject.toml, package.json or lock file found in {args.path}")
    print(report(deps, findings, problems, skipped, files, fetcher.stale))
    # 2 = the scan was incomplete, so CI never mistakes "could not check" for "all clear".
    worst = max((SEVERITIES.index(f.severity) for f in findings), default=-1)
    return 2 if problems or skipped else int(worst >= SEVERITIES.index(args.fail_on))


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")  # Windows consoles (cp1252) must not crash on names
    sys.exit(main())
