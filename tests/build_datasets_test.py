"""Builds the benchmark datasets in tests/data from raw downloads. Run once; the outputs are committed.

    python -m tests.build_datasets_test <folder with the raw downloads>

The folder must contain (see tests/data/README.md for where each comes from):
    pypi_all.zip, npm_all.zip   OSV.dev advisory dumps
    typomind_attacks.csv        Typomind's labelled package-confusion attacks (MIT licence)
    pypi_simple.json            PyPI's full project index (JSON simple API)
Popularity snapshots and the npm benign set are fetched through depwatch's own Fetcher.

Named *_test so the official line counter skips it as a test file on every OS (on Windows it
does not recognise the tests/ folder, because git lists paths with "/").
"""
import csv
import gzip
import json
import os
import random
import sys
import zipfile

import depwatch

OUT = os.path.join(os.path.dirname(__file__), "data")
PYPI_TOP = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
NPM_TOP = ("https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages"
           "?sort=dependent_packages_count&order=desc&per_page=1000&page={}")


def write_gz(name, rows):
    with gzip.open(os.path.join(OUT, name), "wt", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows(rows)
    print(f"{name}: {len(rows)} rows")


def osv_malicious(zip_path, ecosystem):
    """(name, published date) for every MAL- advisory, i.e. every package reported as malicious."""
    rows = set()
    with zipfile.ZipFile(zip_path) as z:
        for entry in z.namelist():
            if entry.startswith("MAL-"):
                advisory = json.loads(z.read(entry))
                for affected in advisory.get("affected", []):
                    if affected.get("package", {}).get("ecosystem") == ecosystem:
                        rows.add((affected["package"]["name"], advisory.get("published", "")[:10]))
    return sorted(rows)


def main(raw):
    os.makedirs(OUT, exist_ok=True)
    # Popularity snapshots shipped with depwatch itself (data/), regenerated here from the same sources:
    # PyPI by downloads; npm by direct dependents (download charts are topped by transitive helpers).
    fetcher = depwatch.Fetcher(os.path.join(raw, "cache"))
    pypi_top = fetcher.get(PYPI_TOP, 365 * depwatch.DAY, lambda d: [r["project"] for r in d["rows"]])
    npm_top = [n for page in range(1, 11) for n in fetcher.get(NPM_TOP.format(page), 365 * depwatch.DAY,
                                                                 lambda d: [p["name"] for p in d])]
    for eco, names in (("pypi", pypi_top), ("npm", npm_top)):
        with open(os.path.join(depwatch.DATA, f"popular-{eco}.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(names) + "\n")

    mal_pypi, mal_npm = osv_malicious(os.path.join(raw, "pypi_all.zip"), "PyPI"), osv_malicious(
        os.path.join(raw, "npm_all.zip"), "npm")
    write_gz("malicious_pypi.csv.gz", mal_pypi)
    write_gz("malicious_npm.csv.gz", mal_npm)

    with open(os.path.join(raw, "typomind_attacks.csv"), encoding="utf-8", errors="replace") as f:
        pairs = [[r["Malicious Package Name"].strip(), r["Original Package Name"].strip(),
                  {"pip": "PyPI", "npm": "npm"}[r["Ecosystem"]]]
                 for r in csv.DictReader(f) if r["Ecosystem"] in ("pip", "npm")]
    write_gz("typosquat_pairs.csv.gz", pairs)

    # Benign sample: random real PyPI projects that are neither popular nor reported as malicious.
    excluded = {depwatch.normalize(n, "PyPI") for n, _ in mal_pypi} | {depwatch.normalize(n, "PyPI") for n in pypi_top}
    with open(os.path.join(raw, "pypi_simple.json"), encoding="utf-8") as f:
        everything = [p["name"] for p in json.load(f)["projects"]]
    candidates = [n for n in everything if depwatch.normalize(n, "PyPI") not in excluded]
    write_gz("benign_pypi.csv.gz", [[n] for n in sorted(random.Random(2026).sample(candidates, 10000))])


if __name__ == "__main__":
    main(sys.argv[1])
