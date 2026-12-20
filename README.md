# depwatch

**Code Olympics Winter 2026 · Sprint lane** (300 lines, standard library only)

depwatch reads a project's dependency files and flags packages that could hurt you: lookalike
(typosquatted) names, names with hidden characters, packages that do not exist, withdrawn,
deprecated or abandoned packages, known vulnerabilities, malware reports, and pip settings that
invite dependency confusion.

![Animated terminal: depwatch runs on the risky example and reports a Cyrillic letter hidden in "requests", an unregistered typo, two packages OSV reports as malware, a dependency-confusion setting and a lookalike of cross-env; 25 findings, exit code 1](docs/demo.gif)

▶ **[Demo video, 86 seconds](https://github.com/NikPihu/depwatch/releases/download/v1.0.0/depwatch-demo.mp4)** (MP4 download, 3.4 MB; also in [`docs/`](docs/depwatch-demo.mp4))

<details><summary>The same run as text</summary>

```
$ python depwatch.py examples/risky-project
depwatch 1.0.0: 18 packages in 4 files, 25 findings

HIGH    --extra-index-url (pip)  examples/risky-project/requirements.txt:2
        dependency-confusion: pip mixes this index with PyPI; the highest version wins
        fix: use one --index-url that proxies PyPI

HIGH    r\u0435quests==2.31.0 (PyPI)  examples/risky-project/requirements.txt:6
        hidden-characters: name contains U+0435 CYRILLIC SMALL LETTER IE; it reads as "requests"
        fix: retype the name by hand as "requests" and confirm that is the package you meant

HIGH    lodahs==4.17.21 (npm)  examples/risky-project/web/package.json (dependencies)
        malware: OSV reports this package as malicious: MAL-2025-25502
        fix: remove it and check every machine that installed it; see https://osv.dev/vulnerability/MAL-2025-25502

MEDIUM  crossenv (npm)  examples/risky-project/web/package.json (dependencies)
        lookalike: "crossenv" is 1 typo away from "cross-env" (#47 most popular on npm)
        fix: fix it if you meant "cross-env"; else --ignore it

LOW     nose==1.3.7 (PyPI)  examples/risky-project/requirements.txt:9
        unmaintained: no release for 11 years (last 2015-06-02)
        fix: check it is still maintained; abandoned packages get taken over (event-stream, 2018)
...
```

</details>

(Real output, shortened; the animation above and `docs/demo.svg` are drawn from the same run. `lodahs` was put in the example as a plain typo of `lodash`; OSV turned
out to have a malware report for it, which is how the malware check came about.)

It is **one Python file with no dependencies of its own**: nothing to install, no account, no
server. A tool that checks your supply chain should not add to it, and at 300 lines you can read
the whole thing before you trust it.

**Tried on 110 well-known projects** (Home Assistant, VS Code, Airflow, Django, React, Next.js and
more): 57,035 packages, a median of 6 seconds per project, no crashes. It flagged a real
dependency-confusion attack on one of Strapi's internal package names, and it showed us four bugs
in depwatch itself, now fixed. Results, mistakes and lessons: **[FIELD_TEST.md](FIELD_TEST.md)**.

Judging this entry? **[JUDGING.md](JUDGING.md)** is a five-minute guide to the evidence.

## Quick start

Needs **Python 3.11 or newer** (for the built-in `tomllib`). Nothing else.

```
git clone https://github.com/NikPihu/depwatch
cd depwatch
python depwatch.py examples/risky-project     # the deliberately risky example
python depwatch.py path/to/your/project       # a folder, or a single dependency file
python -m unittest                            # the test suite (no network needed)
python -m tests.benchmark_test                # the score, measured on real data (offline, ~7 s)
python -m tests.redteam_test                  # 18 hostile inputs against the CLI
```

Keep `depwatch.py` next to its `data/` folder (popularity lists and Unicode's lookalike table).
Registry answers are cached in `~/.cache/depwatch` (or `$DEPWATCH_CACHE`) for a day.

| Option | Meaning |
|---|---|
| `--fail-on {low,medium,high}` | exit 1 if any finding is at least this severe (default `medium`) |
| `--ignore NAME` | trust a package you know is right; repeat for several |
| `--offline` | use only cached data, never the network |

**Exit codes:** `0` nothing at or above `--fail-on` · `1` findings · `2` the scan was incomplete
(an unreadable file, or a check that could not run), so CI never mistakes "could not check" for
"all clear".

It reads `requirements*.txt` / `requirements*.in` (with `-r` includes, extras, markers, line
continuations and index options), `pyproject.toml` (PEP 621, optional dependencies, PEP 735 groups,
Poetry), `package.json` (all four dependency sections, including `npm:` aliases), and the lockfiles
`package-lock.json`, `poetry.lock` and `uv.lock` (every installed package with its exact version,
including your dependencies' dependencies). Folders such as `node_modules`, `.venv` and `.git` are
skipped.

### In CI and before every commit

Both are configuration only (no extra code, nothing installed): depwatch runs from its own checkout.

**GitHub Action**: the step fails on findings (exit 1) and on an incomplete scan (exit 2).

```yaml
- uses: actions/checkout@v5
- uses: NikPihu/depwatch@v1.0.0
  with:
    fail-on: high                 # optional, default medium
    ignore: my-internal-package   # optional, space-separated
```

New advisories are published every day, so a project that has not changed can still become
vulnerable. Running the same step on a schedule catches that between commits:

```yaml
on:
  push:
  pull_request:
  schedule:
    - cron: "0 6 * * 1"   # also every Monday at 06:00 UTC
```

What that looks like over a project's life: depwatch run on all 234 versions of netbox's
`requirements.txt` since 2016, against today's advisories. A project that upgrades keeps the count
falling back; one that stopped (stable-diffusion-webui, unchanged since July 2024) keeps 10 flagged
pins. Details in [FIELD_TEST.md](FIELD_TEST.md#on-every-commit).

![Pinned packages named in an OSV advisory at each commit: netbox rises and falls with its upgrades and is at 1 in December 2026; stable-diffusion-webui stays between 5 and 10 and stops in July 2024](docs/history.svg)

**pre-commit hook**: runs only when a commit touches a dependency file.

```yaml
repos:
  - repo: https://github.com/NikPihu/depwatch
    rev: v1.0.0
    hooks:
      - id: depwatch
```

The hook runs `depwatch.py` with the `python3` on your PATH. On Windows, where `python3` is often
only the Microsoft Store shortcut, use the Action or run `python depwatch.py` directly. This
repository's own CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the tests on Linux
and Windows with Python 3.11 and 3.13, and runs the Action on the risky example, checking that the
build fails as it should.

> ⚠️ `examples/risky-project` contains real malicious and typosquatted package names on purpose.
> **Do not install it.** GitHub may also warn about a hidden Unicode character in its
> `requirements.txt`; that is the Cyrillic `е` in `rеquests`, which is the point of the example.

## Why this exists

Every project trusts hundreds of packages written by strangers, and most of the ways that goes
wrong are quiet: nothing fails, the wrong code just runs.

| Year | What happened | What depwatch checks |
|---|---|---|
| 2016 | [left-pad](https://blog.npmjs.org/post/141577284765/kik-left-pad-and-npm), an 11-line npm package, was unpublished and builds broke worldwide | packages withdrawn or missing from the registry |
| 2017 | [crossenv and dozens of other typosquats](https://blog.npmjs.org/post/163723642530/crossenv-malware-on-the-npm-registry) of popular npm packages stole environment variables | lookalike names |
| 2018 | [event-stream](https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident): a tired maintainer handed a popular package to a stranger, who hid code to steal Bitcoin wallets in a new dependency, `flatmap-stream` | packages with no release for years; `package-lock.json` (flags `flatmap-stream@0.1.1` as malware) |
| 2021 | [Dependency confusion](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610): public packages named like companies' internal ones were installed inside Apple, Microsoft and others | names that are not published at all; `--extra-index-url` |
| 2021 | [Trojan Source](https://trojansource.codes/): invisible and lookalike Unicode characters make code read differently from what it does | hidden characters in package names |
| 2022 | PyTorch's nightly builds, installed with `--extra-index-url`, pulled a fake `torchtriton` from public PyPI | `--extra-index-url` in requirements files |
| 2024 | PyPI [paused new sign-ups and projects](https://www.bleepingcomputer.com/news/security/pypi-suspends-new-user-registration-to-block-malware-campaign/) during an automated campaign of 500+ typosquats of packages like `requests` and `tensorflow` | lookalike names, malware reports |
| 2024 | [xz-utils backdoor](https://nvd.nist.gov/vuln/detail/CVE-2024-3094): "Jia Tan" spent two years earning a maintainer's trust before shipping a backdoor | see below |
| 2026 | Hijacked releases of famous npm packages ([axios 1.14.1](https://osv.dev/vulnerability/MAL-2026-2307), after debug 4.4.2 in 2025), and a malicious `vitest-config` published under the name of an internal Strapi package ([MAL-2026-1487](https://osv.dev/vulnerability/MAL-2026-1487)), which **depwatch flagged in our [field test](FIELD_TEST.md#what-it-found-that-matters)** | malware reports matched to the versions they name; names a project uses but has not published |

**About xz and Jia Tan.** depwatch would *not* have caught xz: it is a Linux system library, not
a PyPI or npm package, and the backdoored releases were fresh, not abandoned. We include it because
it shows that *who maintains a package* is part of your attack surface. depwatch cannot detect a
patient insider; it does flag the conditions attackers look for, such as packages nobody has
released in years.

Existing tools each cover part of this (`pip-audit` and `npm audit` for vulnerabilities, separate
tools for typosquats), and most bring their own dependency tree. depwatch covers both ecosystems
and all of these checks in one readable file.

## How it works

### 1. The whole system

![depwatch architecture: your project files go through readers, offline and online checks, and come out as one report](docs/architecture.svg)

**In simple words:** depwatch reads your dependency files, turns every line into one tidy record
(name, ecosystem, version, where it was written), runs two kinds of checks, and prints one report
with the worst problems first.

- **Offline checks** need nothing but the name and the files in `data/`, so they work on a plane:
  is the name disguised, does it imitate a popular package, does the file mix package indexes?
- **Online checks** ask the public registries about each package: does it exist, was this version
  withdrawn, is it deprecated or abandoned, does OSV.dev know of vulnerabilities or malware?

**Technical details:**

| Part | How |
|---|---|
| Readers | `find_manifests` walks the folder (skipping `node_modules`, `.venv`, …); one parser per format turns lines into a frozen `Dep` dataclass, so a file reached twice (`-r` and the folder walk) is de-duplicated with `dict.fromkeys` |
| Errors | every way a file can fail (encoding, JSON, TOML, missing `-r` target) becomes one `ManifestError` with the file and reason; the scan carries on and exits 2 |
| Fetcher | JSON over HTTPS with a disk cache keyed by URL + request body; only the fields a check needs are stored; on any network error (including a response cut short) it uses an expired copy and says so |
| Parallelism | registry lookups run on 8 threads (`ThreadPoolExecutor`); OSV gets all packages in one batch request |
| Report | sorted high → low; names printed with non-ASCII escaped (`r\u0435quests`) so a disguise is visible and a Windows console cannot crash on it |

### 2. How a name is checked

![The six steps from a dependency name to a finding: read, normalise, hidden-character gate, deletion keys, index lookup, verify](docs/name-checks.svg)

**In simple words:** to decide whether `reqeusts` imitates something, depwatch does not compare it
with all 5,000 popular names. It makes every version of the name with one letter removed
(`eqeusts`, `rqeusts`, `reeusts`, …) and looks those up in a prepared index; `requests` minus its
`e` gives the same string, so it is found instantly. Then it checks the match is really one typo.

**Technical details:**

- **Normalise** with PEP 503 (lowercase; runs of `-`, `_`, `.` are the same).
- **Hidden characters first.** Anything outside `A-Z a-z 0-9 . _ - @ /` is named by its Unicode
  name, then the name is read back with NFKC normalisation followed by Unicode's official lookalike
  table (`data/confusables.txt`, UTS #39). A disguised name is reported once and skips the other
  name checks.
- **SymSpell index** (Garbe, 2012). `Popular` is a dict of name → rank that also maps every
  one-deletion of each popular name, plus the name without separators, back to that name. Two names
  one typo apart always share a deletion, so candidates come from a few dictionary lookups:
  11.7 s → 0.02 s per 1,000 names, with identical results.
- **Verify.** A typo match needs exactly one wrong, missing, extra or swapped letter (a linear check:
  skip the shared start, compare the rest), a popular name of 5+ letters, the same first letter, and,
  if a letter was replaced, a neighbouring key on the keyboard or a vowel for a vowel. Other matches:
  the same name without separators (`crossenv` / `cross-env`, and `babelcli` / `@babel/cli`, since `@`
  and `/` count as separators), or a squatter's affix (`requests-python`, `jquery.js`, `axios-http`).
  The standard way projects move into an npm scope (`babel-traverse` → `@babel/traverse`) is exempt.
- **Most popular wins:** candidates are tried in rank order, so `requestz` is reported against
  `requests`.

### 3. How we improve it: measured, not guessed

![The benchmark loop: real data feeds one score; an idea is kept only if the score rises, the program stays within 300 lines and the tests pass](docs/benchmark-loop.svg)

**In simple words:** every idea has to earn its lines. `python -m tests.benchmark_test` scores
depwatch from 0 to 100 on real data, offline. An idea is kept only if the score goes up, the program
stays within 300 lines and every test passes; otherwise it is dropped and the DEVLOG says why.

**Technical details:**

| Part (weight) | What is measured | Data |
|---|---|---|
| pair recall (30) | documented typosquats flagged by the name checks | 509 attacks with their targets, from the Typomind study (USENIX Security 2023) |
| malware recall (15) | names reported as malicious since July 2026 that the *name checks* flag (OSV's own lookup is not counted, and rules are tuned only on older reports) | 238,000 OSV.dev `MAL-` reports |
| false alarms (25) | alert rate on legitimate packages; 0% scores full, 5% scores zero | 10,000 random real PyPI projects; PyPI and npm packages just below the popular lists |
| disguises (15) | disguised names caught *and* read back correctly | 1,800 generated from popular names with Unicode lookalikes, invisible and fullwidth characters |
| robustness (10) | corrupted dependency files handled without a crash | 1,500 random corruptions |
| speed (5) | time to check 1,000 names | — |
| line gate | over 300 lines (official counting rules) scores 0 | — |

![Two bar charts, one row per kept change: the benchmark score rises from 38.96 to 57.26 and the false-alarm rate on real packages falls from 3.0% to 0.9%](docs/score-history.svg)

<details><summary>The same numbers as a table (every recorded run is in <a href="tests/data/score_history.csv"><code>tests/data/score_history.csv</code></a>)</summary>


| Change | Score | Alert rate | Speed per 1,000 names |
|---|---|---|---|
| First measured version | 38.96 | 3.0% | 11.7 s |
| SymSpell index + exact edit distance | 43.96 | 3.0% | 0.09 s |
| One typo only, names of 5+ letters, scope confusion | 51.70 | 1.4% | 0.02 s |
| Unicode lookalike table, data files, malware check for unpinned packages | 53.28 | 1.4% | 0.02 s |
| Same first letter | 54.31 | 1.1% | 0.02 s |
| A replaced letter must be a neighbouring key (or a vowel) | 55.42 | 0.9% | 0.02 s |
| npm list 2,000 → 5,000 names | 57.02 | 0.9% | 0.02 s |
| More squatter affixes (`.js`, `js`, `-http`, `-dev`) | 57.26 | 0.9% | 0.02 s |

</details>

**What the numbers say honestly:** the name checks catch 22% of documented typosquats. 320 of the 509
attacks target packages outside even our 15,000 / 10,000-name snapshots (mostly old npm attacks on
obscure packages), which no popularity-based check can cover; of the 167 whose target is in the lists
depwatch uses, 111 (66%) are caught. Most other misses are by design: one campaign of ~20 `js-sha3`
variants with far-apart letters, targets under 5 letters (`tar`, `gulp`), and swaps of meaning rather
than spelling (`discord.app`). The 0.9% alert rate is close to, but still above, the ~0.5% that
research tools such as TypoGard report for real installs.

The offline score cannot see one rule that needs the registry: a lookalike with a long release
history is lowered to *low* (next section). Measured separately against the live registries, it
lowered 32 of the 55 false alarms in the benchmark's samples of real packages, and **0 of the 183
attacks** depwatch flags (documented typosquats plus 2,000 OSV malware reports from before the
holdout date). At the default `--fail-on medium`, that takes the alert rate on real packages from
0.9% to about 0.4%.

**And on real projects:** in the [field test](FIELD_TEST.md) on 110 well-known repositories, the
lookalike check flagged 55 of 9,901 different direct dependencies, every one of them a real package
(checked by hand). Release history lowered 39 of them, leaving 16 at *medium*: **0.16% of names**
would fail a build, against 0.9% on the benchmark's samples.

The field test also changed depwatch itself. Its first run produced 373 "malware" findings, nearly
all our bug (reports of hijacked single releases applied to every version), and pnpm `catalog:`
aliases showed up as missing packages:

![Bar chart of findings on 110 repositories before and after the fixes: malware 373 to 26, missing 309 to 211, lookalike 135 to 68](docs/field-test.svg)

## How it is tested

| Command | What it proves |
|---|---|
| `python -m unittest` | 79 tests: every parser edge case, every check, the CLI end to end with canned network answers, every bug found so far, and the oracle comparison (~20 s) |
| `DEPWATCH_FULL_FUZZ=1 python -m unittest tests.test_oracle` | the same oracle comparison on 9,000 names (~1 min) |
| `python -m tests.redteam_test` | 18 hostile inputs against the real CLI: deep `-r` chains, byte-order marks, UTF-16, binary files, 10 MB lines, JSON nested 100,000 deep, corrupted caches, odd names |
| `python -m tests.benchmark_test` | the score on real data (see above) |
| `python -m tests.field_test` | depwatch on 110 well-known repositories, results in `tests/data/field_results.json` ([FIELD_TEST.md](FIELD_TEST.md); needs git and the network, ~40 min) |
| `python -m tests.history_test OWNER/REPO FILE` | depwatch on every past version of one dependency file, as a check on every commit would have run |
| `python -m tests.release_history_test` | the release-history rule against the live registries: 32 of 55 false alarms lowered, 0 of 183 attacks (needs the network) |

## What it checks

| Check | Severity | How |
|---|---|---|
| **hidden-characters** | high | Any character outside `A-Z a-z 0-9 . _ - @ /`, named and read back with NFKC + Unicode's lookalike table |
| **malware** | high | OSV.dev `MAL-` reports. Pinned and locked versions are checked exactly. Unpinned packages count only reports that cover every version (a fake package), not hijacked single releases of a real one such as axios 1.14.1 |
| **vulnerable** | high | Other OSV.dev advisories for the pinned version (PyPI and npm, one batch request) |
| **missing** | high | The name is not published (or was unpublished): anyone could register it and the next install runs their code |
| **dependency-confusion** | high | `--extra-index-url` in a requirements file: pip installs the highest version from any index |
| **lookalike** | medium (low for an established project) | One typo from a popular package (5+ letters, same first letter, a replaced letter must be a neighbouring key), the same name without separators or scope (`crossenv` / `cross-env`, `babelcli` / `@babel/cli`), or a popular name with a squatter's affix (`requests-python`, `jquery.js`). Lowered to *low* when the registry shows 10+ releases with the first 3+ years ago |
| **withdrawn** | high (PyPI) / medium (npm) | The pinned version was yanked (PyPI) or deprecated (npm), with the maintainers' reason |
| **deprecated** | medium | The package itself is deprecated (npm) or marked `Development Status :: 7 - Inactive` (PyPI) |
| **unmaintained** | low | No release for 2+ years |

Data sources: [PyPI JSON API](https://docs.pypi.org/api/json/), the npm registry,
[OSV.dev](https://osv.dev), and the shipped snapshots described in [data/README.md](data/README.md).

## Design decisions

- **One file, standard library only.** That is the Sprint rule, and also the security argument: no
  transitive dependencies to audit, and the whole program is readable in one sitting.
- **Data files instead of downloads.** Popularity lists and Unicode's lookalike table ship in
  `data/`, like a spell checker's dictionary: the name checks work offline and the first run is
  instant. The cost is a dated snapshot; `tests/build_datasets_test.py` regenerates it.
- **Popularity for npm means direct dependents, not downloads.** Ranked by downloads, `cross-env` was
  not in the top 2,000 and the famous `crossenv` typosquat went unflagged; download charts are
  dominated by transitive helpers (`semver`, `ms`) that nobody types.
- **One typo, 5+ letters, same first letter, neighbouring keys.** Each measured: two typos or shorter
  names flagged siblings like `google-cloud-dns` / `google-cloud-kms` and `pipx` / `pipex`; people
  rarely mistype a first letter (`yaql` / `yarl` are both real); and one far-apart wrong letter
  (`requemts`) is more often a different word than a slip. Together: alert rate 3.0% → 0.9%.
- **A long history lowers a lookalike, never hides it.** Following TypoSmart (Jiang et al., 2025),
  which uses registry metadata to cut false alarms: squats are removed or abandoned within weeks,
  so a name with 10+ releases and a first release 3+ years ago is reported as *low*, with the
  reason ("45 releases since 2013"). It stays in the report; only the exit code at the default
  `--fail-on medium` changes. A package taken over later is a different risk, which the
  unmaintained, deprecated and malware checks cover.
- **A malware report applies only to the versions it names.** OSV marks a fake package as malicious
  in every version, but a hijacked release of a real one (axios 1.14.1) only in that release. Our
  first field-test run treated both the same and told every project using `axios` it had malware:
  347 false alarms on 110 repositories. Now a package without an exact version only matches reports
  of a wholly fake package; pinned and locked versions are matched exactly.
- **Proved, not assumed.** The fast path (index + linear one-typo check) is compared in
  `tests/test_oracle.py` with a slow reference that checks every popular name with a textbook
  edit-distance table: identical answers on 9,000 fuzzed names and 20,000 random pairs. Three planted
  bugs each made that test fail.
- **No `re.IGNORECASE` for "normal" characters.** With that flag, `[a-z]` also matches the Kelvin
  sign `K` (U+212A) and the long s `ſ`, exactly the kind of character we hunt for. A test pins this.
- **Never silently "all clear".** Network failures fall back to an expired cache (and say so); with
  no cache, the check is listed under `not checked` and the exit code is 2. Broken files are
  reported, never crash the run.

## Challenges we hit

All written down during the build in [DEVLOG.md](DEVLOG.md). The main ones:

- npm popularity by downloads missed the most famous typosquat.
- `re.IGNORECASE` let the Kelvin sign through as a normal `K`.
- The tool crashed on its own example: a Windows console (cp1252) cannot print `rеquests`. Names are
  now printed escaped (`r\u0435quests`), which also shows where the fake letter is.
- The benchmark found a crash first: a server cut a 6 MB response short and `IncompleteRead`
  bypassed the cache fallback.
- Two ideas that looked good lost on the benchmark: SymSpell's own distance (false alarms 3.0% → 4.6%)
  and bigger popular lists. Applying Unicode's lookalike table before normalisation turned a
  fullwidth `ｍ` into `rn`.
- The official line counter, run on Windows, counted our benchmark as program code (492 lines); the
  benchmark tools are now named `*_test.py`, which it skips on every OS.
- A red-team pass (`tests/redteam_test.py`, 18 hostile inputs) broke 5 things: a 1,500-file `-r` chain
  (crash, then a hang), a UTF-8 byte-order mark (`requests` flagged as disguised), JSON nested 100,000
  deep (crash), a 10 MB package name (hang: the typo index is quadratic in name length) and a corrupted
  cache file. All fixed, each now a unit test.
- The field test on 110 real projects found 347 false malware alarms (OSV reports of hijacked
  releases, such as axios 1.14.1, applied to every version of the package), pnpm `catalog:` aliases
  read as package names, and UTF-16 files we could not read. All fixed, still within 300 lines.
- The first complete version was 381 lines, 81 over the limit. The DEVLOG lists what we cut and why,
  without packing lines together.

## Limitations

- **Transitive dependencies get vulnerability and malware checks only.** `package-lock.json`,
  `poetry.lock` and `uv.lock` are read (every installed package, exact versions, OSV in batches of
  1,000), but those packages get no lookalike or registry checks: other maintainers chose them, and
  there can be thousands. `yarn.lock`, `pnpm-lock.yaml` and `Pipfile.lock` are not read; in the
  field test, 31 of 110 repositories locked their npm packages only that way. Packages from git, a
  folder or a private Poetry index are skipped, because public registries cannot know them.
- **A folder scan reads everything**, including test fixtures that are broken on purpose and
  project templates, and only files named `requirements*.txt` (not `requirements/base.txt`; pass
  such a file directly). Point depwatch at the application folder for the cleanest report.
- **Advisories, not distinct flaws.** OSV often files one flaw under two ids (GHSA and PYSEC), so
  "named in 18 OSV advisories" can mean 9 flaws.
- **Vulnerabilities need exact versions.** Ranges like `>=2.0` are checked for malware reports only;
  the report says how many. Pin versions or use a lockfile to include them.
- **Lookalikes are a signal, not a verdict.** A real but unpopular package can sit one letter from a
  popular one (`tensorflow-gpu` vs `tensorflow-cpu`); that is why lookalikes are *medium* and
  `--ignore` exists. Measured alert rate: 0.9% on names alone, about 0.4% at medium once release
  history is checked.
- **Only the most popular names are compared**: 5,000 on PyPI and 5,000 on npm, from dated snapshots.
- **It flags risk signals, not proven malware**, apart from OSV's own malware reports. It does not
  read package code.

## How we used AI tools

We used Claude Code (Anthropic's coding assistant) throughout: to research the problem, papers and
past incidents, to draft the code, tests, benchmark and diagrams, and to cut the program down to the
line limit. We chose the idea and the scope, ran every change, read the code, and can explain each
part. Every problem in the DEVLOG is something that actually happened while building.

We also asked a second assistant, Gemini (in Antigravity), to test depwatch independently on
projects of its choice; the two bugs it reported are described in [FIELD_TEST.md](FIELD_TEST.md) and
fixed. The demo video's narration is synthesised with Sarvam AI's text-to-speech (an Indian English
voice) from a script we wrote; the terminal output in it is from real runs.

## Line count

Measured with the official counter: put `sprint_count.py` from the brief in the repository folder
and run `python3 sprint_count.py`.

```
   300  depwatch.py
   300  TOTAL of 300: inside the limit
```

Tests and the benchmark (`tests/`), docs, diagrams and data files are free under the Sprint rules.
