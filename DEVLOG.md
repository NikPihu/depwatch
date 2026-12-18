# depwatch build log

Short notes written while building, during Code Olympics Winter 2026 (18–21 Dec, Sprint lane).
Each entry: what happened, why, and what we changed. Nothing here is written after the fact.

## 18 Dec

- **18:00 UTC – kickoff.** Plan: one Python file, standard library only, that checks dependency files for
  lookalike (typosquatted) names, hidden characters, unhealthy packages and known vulnerabilities.
- **Data sources checked.** PyPI popularity: the community top-pypi-packages list (moved from
  `hugovk.github.io` to `hugovk.dev`, so we must follow redirects). npm popularity: the ecosyste.ms API.
  Vulnerabilities: OSV.dev batch API.
- **ecosyste.ms rejects Python's default User-Agent** (HTTP 429 with a message asking for a descriptive
  one). We send `depwatch/<version> (+repo URL)`. One page of 1,000 npm packages takes 15–30 s, so the
  list must be cached between runs.
- **Windows default encoding broke JSON reading.** `open()` on Windows uses cp1252, and the npm data
  contains UTF-8 characters, so `json.load` crashed. Every read and write in depwatch passes
  `encoding="utf-8"` explicitly.
- **Parser decision: loose package-name pattern.** A strict `[A-Za-z0-9._-]+` name pattern would
  silently drop `rеquests` (Cyrillic е) or a name with a zero-width space, which are exactly the names
  we want to catch. The pattern instead accepts anything up to a PEP 508 delimiter, and a test confirms
  hidden characters reach the checks.
- **npm aliases.** `"lodash": "npm:lodahs@4.17.21"` installs `lodahs` under the name `lodash`, so the
  readable name in package.json hides the real package. The parser checks the real target instead.
- **`python -m unittest` found 0 tests** until `tests/__init__.py` existed; discovery only enters
  packages.
- **Popular npm by downloads missed the most famous typosquat.** First version ranked npm packages by
  download count. `crossenv` (the 2017 typosquat of `cross-env`) was *not* flagged, because `cross-env`
  was not in the top 2,000: download charts are topped by transitive helpers like `semver`, `ms` and
  `debug` that nobody types by hand. Switched to ranking by *direct dependents* (how many packages list
  it in their own package.json). `cross-env` moved to #47 and `crossenv`, `babelcli`, `lodahs`,
  `mongose` are now caught.
- **`re.IGNORECASE` lets the Kelvin sign through.** The "is this a normal name character" pattern first
  used `[a-z]` with `re.IGNORECASE`. In Python's Unicode mode that also matches `K` (U+212A KELVIN SIGN)
  and `ſ` (U+017F LONG S), so a name like `Keras` written with the Kelvin sign would pass as clean.
  The pattern now spells out `A-Za-z`, and a test pins it: re-introducing the flag makes it fail.
- **False positives seen on real names:** `tensorflow-gpu` is one letter from `tensorflow-cpu`; it is a
  real (deprecated) package. Lookalikes are reported as *medium*, never high on their own, and names
  can be listed in `.depwatch-ignore`. Names under 4 characters are skipped for typo distance: `six`,
  `sax`, `ms`, `mx` are all real and one letter apart.
- **Duplicate findings.** `requirements-dev.txt` was read twice, once through `-r` from
  `requirements.txt` and once by the folder walk, so every finding in it appeared twice. `Dep` is now a
  frozen (hashable) dataclass and repeats are dropped with `dict.fromkeys`.
- **The tool crashed on the attack it exists to show.** On a Windows console (cp1252), printing the
  Cyrillic `rеquests` raised `UnicodeEncodeError`. Names are now printed with non-ASCII escaped
  (`r\u0435quests`), which also shows exactly where the fake letter sits, and stdout never crashes on
  characters in registry messages.
- **A real malware hit in our own example.** The example `lodahs` (typo of lodash) came back from OSV
  with `MAL-2025-25502`, a malicious-package report. `MAL-` entries are now reported as *malware*
  instead of being mixed into "vulnerabilities".
- **First full version was 381 lines, 81 over the Sprint limit.** Measured with the official
  `sprint_count.py`. Cuts, in order of what we were willing to lose:
  - shared one `read()` helper for all three file parsers (errors handled once);
  - dropped the PyPI project-status (PEP 792) lookup: it cost one extra request per package, and
    quarantined projects already show up as "not published";
  - dropped "pinned version does not exist": the install fails loudly anyway, and depwatch is about
    *silent* risks;
  - one OSV batch request instead of a batching loop (OSV takes 1,000 queries; bigger projects get
    the check reported as skipped, never silently passed);
  - `.depwatch-ignore` file replaced by `--ignore NAME`, and JSON output dropped (exit codes cover CI).
  Result: 291 lines, without packing lines together.
- **Exit code when offline.** A test with the network down showed depwatch exiting 0 after skipping
  every check, which CI would read as "all clear". Incomplete scans now exit 2.
