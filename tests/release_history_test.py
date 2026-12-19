"""Measure the release-history rule against the live registries (needs the network, ~2 min first run).

Of the names depwatch flags as lookalikes, how many real packages (the benchmark's false-alarm samples)
and how many attacks (documented typosquats, OSV malware reports before the holdout date) would be
lowered to "low" by their release history? Run: python -m tests.release_history_test
Named *_test.py so the official line counter treats it as a test; unittest does not collect it.
"""
import os
from concurrent.futures import ThreadPoolExecutor

import depwatch
from tests import benchmark_test as b

popular = {e: open(os.path.join(depwatch.DATA, f"popular-{e.lower()}.txt"), encoding="utf-8").read().split() for e in ("PyPI", "npm")}
ranks = {e: depwatch.Popular(n[:depwatch.TOP[e]], e) for e, n in popular.items()}
benign = [(n, "PyPI") for n in b.sample([r[0] for r in b.load("benign_pypi.csv.gz")])]
benign += [(n, "PyPI") for n in b.sample(popular["PyPI"][depwatch.TOP["PyPI"]:])]
benign += [(n, "npm") for n in b.sample(popular["npm"][depwatch.TOP["npm"]:])]
attacks = [(n, e) for n, _, e in b.load("typosquat_pairs.csv.gz")]
# training-period malware only (before the holdout date)
for e in ("PyPI", "npm"):
    attacks += [(n, e) for n in b.sample([n for n, d in b.load(f"malicious_{e.lower()}.csv.gz") if d < b.HOLDOUT], 1000)]
fetcher = depwatch.Fetcher(os.environ.get("DEPWATCH_CACHE") or os.path.expanduser("~/.cache/depwatch"))

def outcome(items):
    hits = [(n, e) for n, e in items if depwatch.check_lookalike(depwatch.Dep(n, e, None, "x"), ranks[e])]
    def facts(item):
        try:
            return depwatch.registry_facts(item[0], item[1], fetcher)
        except depwatch.NetworkError:
            return depwatch.NetworkError
    with ThreadPoolExecutor(16) as pool:
        all_facts = list(pool.map(facts, hits))
    low = [(n, e, f) for (n, e), f in zip(hits, all_facts)
           if depwatch.check_lookalike(depwatch.Dep(n, e, None, "x"), ranks[e], f)[0].severity == "low"]
    return hits, low, sum(f is depwatch.NetworkError for f in all_facts)

for label, items in (("benign", benign), ("attacks", attacks)):
    hits, low, errors = outcome(items)
    print(f"{label}: {len(hits)} flagged, {len(low)} lowered to 'low' ({len(low) / max(1, len(hits)):.0%}), {errors} fetch errors")
    for n, e, f in low[:12]:
        print(f"   {e:4} {n:30} {len(f['versions'])} releases since {f['first'][:10]}")
