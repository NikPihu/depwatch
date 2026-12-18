# depwatch

**Code Olympics Winter 2026 · Sprint lane** (300 lines, standard library only)

depwatch reads a project's dependency files and flags packages that could hurt you: lookalike
(typosquatted) names, names with hidden characters, packages that do not exist, withdrawn,
deprecated or abandoned packages, and pinned versions with known vulnerabilities or malware reports.

It is **one Python file with no dependencies of its own**: nothing to install, no account, no
server. A tool that checks your supply chain should not add to it, and at 292 lines you can read
the whole thing before you trust it.

```
$ python depwatch.py examples/risky-project
depwatch 0.1.0: 15 packages in 3 files, 22 findings

HIGH    r\u0435quests==2.31.0 (PyPI)  examples/risky-project/requirements.txt:5
        hidden-characters: name contains U+0435 CYRILLIC SMALL LETTER IE; it reads as "requests"
        fix: retype the name by hand as "requests" and confirm that is the package you meant

HIGH    lodahs==4.17.21 (npm)  examples/risky-project/web/package.json (dependencies)
        malware: OSV reports this package as malicious: MAL-2025-25502
        fix: remove it and check every machine that installed it; see https://osv.dev/vulnerability/MAL-2025-25502

MEDIUM  crossenv (npm)  examples/risky-project/web/package.json (dependencies)
        lookalike: "crossenv" is 1 typo away from "cross-env" (#47 most popular on npm)
        fix: if you meant "cross-env", fix the name; if not, run with --ignore crossenv

LOW     nose==1.3.7 (PyPI)  examples/risky-project/requirements.txt:8
        unmaintained: no release for 11 years (last 2015-06-02)
        fix: check it is still maintained; abandoned packages get taken over (event-stream, 2018)
...
```

(Real output, shortened. `lodahs` was put in the example as a plain typo of `lodash`; OSV turned
out to have a malware report for it, which is how the malware check came about.)

## Quick start

Needs **Python 3.11 or newer** (for the built-in `tomllib`). Nothing else.

```
git clone https://github.com/NikPihu/depwatch
cd depwatch
python depwatch.py examples/risky-project     # the deliberately risky example
python depwatch.py path/to/your/project       # a folder, or a single dependency file
python -m unittest                            # the test suite (no network needed)
```

The first run downloads the popular-package lists (about 30 seconds, mostly npm); after that
everything is cached in `~/.cache/depwatch` and a re-run takes well under a second.

| Option | Meaning |
|---|---|
| `--fail-on {low,medium,high}` | exit 1 if any finding is at least this severe (default `medium`) |
| `--ignore NAME` | trust a package you know is right; repeat for several |
| `--offline` | use only cached data, never the network |

**Exit codes:** `0` nothing at or above `--fail-on` · `1` findings · `2` the scan was incomplete
(an unreadable file, or a check that could not run), so CI never mistakes "could not check" for
"all clear".

It reads `requirements*.txt` / `requirements*.in` (with `-r` includes, extras, markers and line
continuations), `pyproject.toml` (PEP 621, optional dependencies, PEP 735 groups, Poetry) and
`package.json` (all four dependency sections, including `npm:` aliases). Folders such as
`node_modules`, `.venv` and `.git` are skipped.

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
| 2018 | [event-stream](https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident): a tired maintainer handed a popular package to a stranger, who added code to steal Bitcoin wallets | packages with no release for years |
| 2021 | [Dependency confusion](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610): public packages named like companies' internal ones were installed inside Apple, Microsoft and others | names that are not published at all |
| 2021 | [Trojan Source](https://trojansource.codes/): invisible and lookalike Unicode characters make code read differently from what it does | hidden characters in package names |
| 2024 | PyPI [paused new sign-ups and projects](https://www.bleepingcomputer.com/news/security/pypi-suspends-new-user-registration-to-block-malware-campaign/) during an automated campaign of 500+ typosquats of packages like `requests` and `tensorflow` | lookalike names, malware reports |
| 2024 | [xz-utils backdoor](https://nvd.nist.gov/vuln/detail/CVE-2024-3094): "Jia Tan" spent two years earning a maintainer's trust before shipping a backdoor | see below |

**About xz and Jia Tan.** depwatch would *not* have caught xz: it is a Linux system library, not
a PyPI or npm package, and the backdoored releases were fresh, not abandoned. We include it because
it shows that *who maintains a package* is part of your attack surface. depwatch cannot detect a
patient insider; it does flag the conditions attackers look for, such as packages nobody has
released in years.

Existing tools each cover part of this (`pip-audit` and `npm audit` for vulnerabilities, separate
tools for typosquats), and most bring their own dependency tree. depwatch covers both ecosystems
and all of these checks in one readable file.

## What it checks

| Check | Severity | How |
|---|---|---|
| **hidden-characters** | high | Any character outside `A-Z a-z 0-9 . _ - @ /` is named (e.g. `U+0435 CYRILLIC SMALL LETTER IE`) and the name is shown as it *reads*, after Unicode NFKC folding plus a table of Cyrillic and Greek letters that look Latin |
| **malware** | high | OSV.dev entries with a `MAL-` id (malicious-package reports) for the pinned version |
| **vulnerable** | high | Other OSV.dev advisories for the pinned version (PyPI and npm, one batch request) |
| **missing** | high | The name is not published (or was unpublished): anyone could register it and the next install runs their code |
| **lookalike** | medium | One typo from a popular package (two for names of 9+ letters), same name without separators (`crossenv` / `cross-env`), or a popular name with a squatter's affix (`requests-python`) |
| **withdrawn** | high (PyPI) / medium (npm) | The pinned version was yanked (PyPI) or deprecated (npm), with the maintainers' reason |
| **deprecated** | medium | The package itself is deprecated (npm) or marked `Development Status :: 7 - Inactive` (PyPI) |
| **unmaintained** | low | No release for 2+ years |

Data sources: [PyPI JSON API](https://docs.pypi.org/api/json/), the npm registry,
[OSV.dev](https://osv.dev), the top 5,000 PyPI packages from
[top-pypi-packages](https://hugovk.dev/top-pypi-packages/) and the 2,000 npm packages with the most
direct dependents from [ecosyste.ms](https://packages.ecosyste.ms).

## Design decisions

- **One file, standard library only.** That is the Sprint rule, and also the security argument: no
  transitive dependencies to audit, and the whole program is readable in one sitting.
- **Popularity for npm means direct dependents, not downloads.** Our first version ranked npm by
  downloads and failed to flag `crossenv`, the most famous npm typosquat, because `cross-env` was not
  in the top 2,000. Download charts are dominated by transitive helpers (`semver`, `ms`) that nobody
  types. Ranking by how many packages list it directly moved `cross-env` to #47. (See
  [DEVLOG.md](DEVLOG.md).)
- **Damerau-Levenshtein distance**, so a swapped pair of letters (`reqeusts`) counts as one typo,
  with an early exit so 5,000 comparisons per name stay fast in pure Python. Names under 4 letters
  are skipped (`six`, `sax`, `ms`, `mx` are all real), and two typos are allowed only for 9+ letter
  names.
- **The most popular match wins.** The popular lists are kept in rank order, so `requestz` is
  reported against `requests`, not some rarer neighbour.
- **No `re.IGNORECASE` for "normal" characters.** With that flag, `[a-z]` also matches the Kelvin
  sign `K` (U+212A) and the long s `ſ`, exactly the kind of character we hunt for. A test pins this.
- **A disguised name is reported once.** `rеquests` is a hidden-character finding; it is not also
  reported as missing or as a lookalike.
- **Never silently "all clear".** Network failures fall back to an expired cache (and say so); with
  no cache, the check is listed under `not checked` and the exit code is 2. Broken files are
  reported, never crash the run.
- **Only shaped data is cached.** The fetcher stores just the fields a check needs (e.g. names, not
  whole npm documents), keyed by URL and request body.
- **Registry lookups run in parallel** (8 threads); they dominate the run time on a cold cache.

## Challenges we hit

All written down during the build in [DEVLOG.md](DEVLOG.md). The main ones:

- npm popularity by downloads missed the most famous typosquat (above).
- `re.IGNORECASE` let the Kelvin sign through as a normal `K`.
- The tool crashed on its own example: a Windows console (cp1252) cannot print `rеquests`, so the
  hidden-character finding raised `UnicodeEncodeError`. Names are now printed escaped
  (`r\u0435quests`), which also shows where the fake letter is.
- A requirements file reached both through `-r` and by the folder walk produced every finding twice.
- The first complete version was 381 lines, 81 over the limit. The DEVLOG lists what we cut and
  why, without packing lines together.
- With the network down, the first version exited 0 after skipping every check.

## Limitations

- **Only direct dependencies.** Lockfiles (`package-lock.json`, `poetry.lock`) are not read, so
  packages pulled in by your dependencies are not checked.
- **Vulnerabilities need exact versions.** Ranges like `>=2.0` are not resolved; the report says how
  many packages were skipped for this. Pin with `pip freeze` or a lockfile to include them.
- **Lookalikes are a signal, not a verdict.** A real but unpopular package can sit one letter from a
  popular one (`tensorflow-gpu` vs `tensorflow-cpu`); that is why lookalikes are *medium* and
  `--ignore` exists.
- **Only the most popular names are compared**: 5,000 on PyPI and 2,000 on npm.
- **OSV.dev takes up to 1,000 queries per batch**; with more pinned packages, the vulnerability check
  is reported as skipped.
- **It flags risk signals, not proven malware**, apart from OSV's own malware reports. It does not
  read package code.
- **It relies on public services** (PyPI, npm, OSV.dev, ecosyste.ms, top-pypi-packages); results are
  only as current as they are.

## How we used AI tools

We used Claude Code (Anthropic's coding assistant) throughout: to research the problem and past
incidents, to draft the code and tests, and to cut the program down to the line limit. We chose the
idea and the scope, ran every change, read the code, and can explain each part. Every problem in
the DEVLOG is something that actually happened while building.

## Line count

Measured with the official counter: put `sprint_count.py` from the brief in the repository folder
and run `python3 sprint_count.py`.

```
   292  depwatch.py
   292  TOTAL of 300: inside the limit
```

Tests (`tests/`), docs and the example's data files are free under the Sprint rules.
