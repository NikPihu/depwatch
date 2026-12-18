"""depwatch benchmark: one score from 0 to 100, measured offline on real data, so every change can be
judged by whether the number goes up.

    python -m tests.benchmark_test            # print the score and its parts
    python -m tests.benchmark_test --record   # also append the result to tests/data/score_history.csv

Parts (weights in brackets):
  pair recall      [30]  labelled typosquats from the Typomind study (malicious name -> its target)
                         flagged by the name checks
  osv recall       [15]  packages reported as malicious to OSV.dev since HOLDOUT that the name checks
                         flag. Only the name checks count: OSV's own lookup would find them by definition.
                         Ideas are tuned on older reports only, so this measures unseen attacks.
  false alarms     [25]  alert rate on legitimate packages (random real PyPI projects, PyPI ranks just
                         below the popular list, npm ranks just below it). 0% scores full, 5% or more zero.
  disguises        [15]  generated disguised names (Unicode lookalikes, invisible and fullwidth
                         characters) that are caught AND read back as the right name
  robustness       [10]  randomly corrupted dependency files handled without a crash
  speed            [5]   1,000 names checked in 1 s scores full, 10 s or more zero
A program over 300 counted lines scores 0 (Sprint rule, counted like the official sprint_count.py).

Named *_test so the official line counter skips it as a test file on every OS (on Windows it
does not recognise the tests/ folder, because git lists paths with "/").
"""
import ast
import csv
import gzip
import io
import math
import os
import random
import subprocess
import sys
import tempfile
import time
import tokenize

import depwatch

DATA = os.path.join(os.path.dirname(__file__), "data")
HOLDOUT = "2026-07-01"   # OSV reports from this date on are never looked at while tuning
SAMPLE = 2000            # names per set, fixed seed, to keep a run around a minute
WEIGHTS = {"pair_recall": 30, "osv_recall": 15, "false_alarms": 25, "disguises": 15, "robustness": 10, "speed": 5}
INVISIBLE = ["​", "‌", "‍", "⁠", "﻿", "­"]


def load(name):
    with gzip.open(os.path.join(DATA, name), "rt", encoding="utf-8", newline="") as f:
        return list(csv.reader(f))


def sample(rows, n=SAMPLE, seed=7):
    return rows if len(rows) <= n else random.Random(seed).sample(rows, n)


def flagged(name, ecosystem, ranks):
    dep = depwatch.Dep(name, ecosystem, None, "benchmark")
    return depwatch.check_hidden(dep) or depwatch.check_lookalike(dep, ranks[ecosystem])


def rate(names, ecosystem, ranks):
    return sum(bool(flagged(n, ecosystem, ranks)) for n in names) / max(1, len(names))


def counted_lines(path):
    """Same rule as the official counter: code lines minus docstrings, long lines count extra."""
    src = open(path, encoding="utf-8").read()
    code = {line for t in tokenize.generate_tokens(io.StringIO(src).readline)
            if t.type not in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                              tokenize.ENDMARKER) for line in range(t.start[0], t.end[0] + 1)}
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and ast.get_docstring(node) is not None:
            code -= set(range(node.body[0].lineno, node.body[0].end_lineno + 1))
    rows = src.split("\n")
    return sum(max(1, math.ceil(len(rows[k - 1].rstrip()) / 120)) for k in code)


def confusable_letters():
    """Unicode's official lookalikes for each lowercase letter and digit (confusables.txt, UTS #39)."""
    table = {}
    with open(os.path.join(depwatch.DATA, "confusables.txt"), encoding="utf-8-sig") as f:
        for line in f:
            fields = line.split("#", 1)[0].split(";")
            if len(fields) >= 2 and fields[0].strip():
                source = "".join(chr(int(h, 16)) for h in fields[0].split())
                target = "".join(chr(int(h, 16)) for h in fields[1].split())
                if len(target) == 1 and (target.islower() or target.isdigit()) and target.isascii() and not source.isascii():
                    table.setdefault(target, []).append(source)
    return table


def disguises(popular_names):
    """(disguised name, the name it should read as) for a spread of tricks on popular names."""
    rng, letters, cases = random.Random(11), confusable_letters(), []
    for name in popular_names:
        swappable = [i for i, c in enumerate(name) if c in letters]
        if swappable:
            i = rng.choice(swappable)
            cases.append((name[:i] + rng.choice(letters[name[i]]) + name[i + 1:], name))
        i = rng.randrange(1, len(name)) if len(name) > 1 else 1
        cases.append((name[:i] + rng.choice(INVISIBLE) + name[i:], name))
        cases.append(("".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in name), name))  # fullwidth
    return cases


def disguise_score(cases):
    caught = 0
    for disguised, real in cases:
        found = depwatch.check_hidden(depwatch.Dep(disguised, "PyPI", None, "benchmark"))
        caught += bool(found) and f'reads as "{real}"' in found[0].message
    return caught / len(cases)


def mutate(text, rng):
    """One random corruption of a dependency file's text."""
    pos = rng.randrange(len(text) + 1)
    junk = rng.choice(["\x00", "\\", "\n", "[", "]", "{", "}", '"', "==", "@", ";", "#", "-r", "‮", "é",
                       "\ud800" * 0, "x" * 500, "-r requirements.txt", "npm:", "\t"])
    return rng.choice([text[:pos], text[:pos] + junk + text[pos:], text[:pos] + text[pos + rng.randrange(1, 9):],
                       text * rng.randrange(2, 4)])


def robustness(cases=1500):
    rng = random.Random(5)
    seeds = {"requirements.txt": "requests==2.31.0\nflask[async]>=2 ; python_version>'3.8'\n-r more.txt\n",
             "package.json": '{"dependencies": {"react": "18.2.0", "x": "npm:@a/b@1.0.0"}, "devDependencies": {}}',
             "pyproject.toml": '[project]\ndependencies = ["httpx==0.27"]\n[project.optional-dependencies]\nd = ["a"]\n',
             "package-lock.json": '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}, '
                                  '"node_modules/a/node_modules/@s/b": {"version": "2.0.0", "link": true}}}',
             "requirements-bom.txt": "\ufeffrequests==2.0\r\nflask\r\n--extra-index-url https://x\r\n"}
    crashes = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(cases):
            name = rng.choice(list(seeds))
            path = os.path.join(tmp, name)
            with open(path, "wb") as f:  # a fifth of the files in UTF-16, which some Windows editors write
                f.write(mutate(seeds[name], rng).encode("utf-16" if rng.random() < 0.2 else "utf-8", "surrogatepass"))
            try:
                for found, parser in depwatch.find_manifests(path):
                    parser(found)
            except depwatch.ManifestError:
                pass  # a clear "cannot read" message is the correct outcome for broken input
            except Exception as e:  # anything else is a crash
                crashes += 1
                if crashes <= 3:
                    print(f"  crash on {name}: {e.__class__.__name__}: {e}"[:200])
    return 1 - crashes / cases


def speed(ranks, names):
    start = time.perf_counter()
    for n in names[:1000]:
        flagged(n, "PyPI", ranks)
    seconds = time.perf_counter() - start
    return max(0.0, min(1.0, (10 - seconds) / 9)), seconds


def run():
    popular = {eco: open(os.path.join(depwatch.DATA, f"popular-{eco.lower()}.txt"), encoding="utf-8").read().split()
               for eco in ("PyPI", "npm")}
    ranks = {eco: depwatch.Popular(names[:depwatch.TOP[eco]], eco) for eco, names in popular.items()}
    m = {}
    pairs = load("typosquat_pairs.csv.gz")
    m["pair_recall"] = sum(bool(flagged(n, eco, ranks)) for n, _, eco in pairs) / len(pairs)
    holdout = {eco: [n for n, d in load(f"malicious_{eco.lower()}.csv.gz") if d >= HOLDOUT] for eco in popular}
    m["osv_recall"] = sum(rate(sample(holdout[eco]), eco, ranks) for eco in popular) / 2
    near = {eco: popular[eco][depwatch.TOP[eco]:] for eco in popular}  # legitimate, just below the cut-off
    # Guard against measuring false alarms on a shrinking set: a list that swallows almost all of the
    # snapshot would leave few "just below" names, and the alert rate would look better than it is.
    assert all(len(names) >= SAMPLE for names in near.values()), "popular list too close to the snapshot size"
    alarms = [rate(sample([r[0] for r in load("benign_pypi.csv.gz")]), "PyPI", ranks),
              rate(sample(near["PyPI"]), "PyPI", ranks), rate(sample(near["npm"]), "npm", ranks)]
    m["alert_rate"] = sum(alarms) / len(alarms)
    m["false_alarms"] = max(0.0, 1 - m["alert_rate"] / 0.05)
    m["disguises"] = disguise_score(disguises(popular["PyPI"][:300] + popular["npm"][:300]))
    m["robustness"] = robustness()
    m["speed"], m["seconds_per_1000"] = speed(ranks, [n for n, _, _ in pairs] + near["PyPI"])
    m["lines"] = counted_lines(depwatch.__file__)
    m["score"] = 0.0 if m["lines"] > 300 else sum(WEIGHTS[k] * m[k] for k in WEIGHTS)
    m["details"] = {"alert_rates": [round(a, 4) for a in alarms], "pairs": len(pairs),
                    "holdout": {eco: len(v) for eco, v in holdout.items()}}
    return m


def main():
    m = run()
    for key in WEIGHTS:
        print(f"{key:<14} {m[key]:7.3f}  x{WEIGHTS[key]:<3} = {WEIGHTS[key] * m[key]:6.2f}")
    print(f"{'alert rate':<14} {m['alert_rate']:7.2%}   per set {m['details']['alert_rates']}")
    print(f"{'speed':<14} {m['seconds_per_1000']:7.2f} s per 1,000 names")
    print(f"{'lines':<14} {m['lines']:7d} of 300")
    print(f"{'SCORE':<14} {m['score']:7.2f} / 100")
    if "--record" in sys.argv:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        note = sys.argv[sys.argv.index("--record") + 1] if len(sys.argv) > sys.argv.index("--record") + 1 else ""
        path = os.path.join(DATA, "score_history.csv")
        new = not os.path.exists(path)
        with open(path, "a", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            if new:
                writer.writerow(["time_utc", "commit", "score", *WEIGHTS, "alert_rate", "lines", "note"])
            writer.writerow([time.strftime("%Y-%m-%d %H:%M", time.gmtime()), commit, f"{m['score']:.2f}",
                             *(f"{m[k]:.4f}" for k in WEIGHTS), f"{m['alert_rate']:.4f}", m["lines"], note])


if __name__ == "__main__":
    main()
