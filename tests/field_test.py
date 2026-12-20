"""Field test: run depwatch on well-known public repositories and save what it finds.

Run: python -m tests.field_test [WORKDIR]   (needs git and the network; about 20 minutes the first time)
Each repository in tests/data/field_repos.txt is cloned shallowly with only its dependency files checked
out (sparse checkout, no source code), then scanned exactly as `depwatch.py <folder>` would scan it.
Results go to tests/data/field_results.json; the numbers in FIELD_TEST.md come from that file.
Named *_test.py so the official line counter treats it as a test; unittest does not collect it.
"""
import json, os, subprocess, sys, tempfile, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import depwatch

HERE = os.path.dirname(os.path.abspath(__file__))
# Also *requirements*.txt and everything under a requirements/ folder, which -r lines often point to.
PATTERNS = ["requirements*.txt", "requirements*.in", "*requirements*.txt", "requirements/**", "pyproject.toml",
            "package.json", "package-lock.json", "poetry.lock", "uv.lock"]
# Some repositories hold paths Windows cannot create (searxng); only dependency files are checked out anyway.
GIT = ["git", "-c", "core.protectNTFS=false"]


def repos():
    with open(os.path.join(HERE, "data", "field_repos.txt"), encoding="utf-8") as f:
        return [line.split() for line in f if line.strip() and not line.startswith("#")]


def clone(work, slug):
    """Shallow, blobless, sparse clone: only the dependency files are downloaded."""
    folder = os.path.join(work, slug.replace("/", "__"))
    git = lambda *a: subprocess.run([*GIT, "-C", folder, *a], capture_output=True, text=True, check=True).stdout
    if not os.path.isdir(os.path.join(folder, ".git")):
        subprocess.run([*GIT, "clone", "--depth", "1", "--filter=blob:none", "--no-checkout", "--quiet",
                        f"https://github.com/{slug}.git", folder], capture_output=True, text=True, check=True)
    git("sparse-checkout", "set", "--no-cone", *PATTERNS)
    git("checkout", "--quiet")
    return folder, git("rev-parse", "HEAD").strip()


def main(work):
    fetcher = depwatch.Fetcher(os.path.join(work, "cache"))
    rows = repos()
    with ThreadPoolExecutor(6) as pool:
        clones = list(pool.map(lambda r: _try(clone, work, r[0]), rows))
    results = []
    for (slug, group), cloned in zip(rows, clones):
        if isinstance(cloned, Exception):
            results.append({"repo": slug, "group": group, "error": f"clone failed: {cloned}"})
            continue
        folder, sha = cloned
        start = time.perf_counter()
        deps, findings, problems, skipped, files = depwatch.scan(folder, fetcher)
        seconds = time.perf_counter() - start
        rel = lambda s: s.replace(folder + os.sep, "").replace(os.sep, "/")
        result = {"repo": slug, "group": group, "commit": sha, "seconds": round(seconds, 2),
                  "files": [rel(p) for p, _ in files],
                  "packages": len({(d.name, d.ecosystem) for d in deps}),
                  "direct": len({(d.name, d.ecosystem) for d in deps if not d.source.endswith("(installed)")}),
                  "pinned": sum(bool(d.version) for d in deps),
                  "problems": [rel(p) for p in problems], "skipped": skipped,
                  "findings": [{"severity": f.severity, "check": f.check, "name": f.dep.name,
                                "ecosystem": f.dep.ecosystem, "version": f.dep.version,
                                "source": rel(f.dep.source), "message": f.message, "fix": f.fix} for f in findings]}
        results.append(result)
        counts = Counter(f["check"] for f in result["findings"])
        print(f"{slug:45} {len(files):4} files {result['packages']:6} pkgs {seconds:6.1f}s  {dict(counts)}", flush=True)
    out = {"run": datetime.now(timezone.utc).isoformat(timespec="seconds"), "depwatch": depwatch.VERSION,
           "results": results}
    with open(os.path.join(HERE, "data", "field_results.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)


def _try(fn, *args):
    try:
        return fn(*args)
    except subprocess.CalledProcessError as e:
        return RuntimeError((e.stderr or "").strip().splitlines()[-1:] or "git failed")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(tempfile.gettempdir(), "depwatch_field"))
