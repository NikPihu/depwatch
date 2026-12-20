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

## 18–19 Dec: measuring instead of guessing

- **Built a benchmark** (`python -m tests.benchmark_test`): one score from 0 to 100 on real data,
  offline: 509 documented typosquats with their targets (Typomind study), 238,000 names reported as
  malicious to OSV.dev, 10,000 random real PyPI projects and two "just below the popular list" sets
  for false alarms, generated Unicode disguises, fuzzed files, speed, and the 300-line gate. Every
  recorded run is in `tests/data/score_history.csv`. **Baseline: 38.96.**
- **The benchmark found a crash** before it found anything else: a server cut a 6 MB response short and
  `http.client.IncompleteRead` (not a `URLError`) went straight through the fallback. Now caught.
- **What the baseline showed:** only 18% of documented typosquats were flagged, 3% of legitimate
  packages were flagged (research tools aim for about 0.5%), and 11.7 s per 1,000 names.
  62% of the documented attacks target packages that are not in any top-15,000 list, mostly old npm
  attacks on obscure packages, so a popularity list has a hard ceiling there.
- **SymSpell index (Garbe, 2012): 130x faster.** Every popular name with one character deleted is put in
  a dictionary; two names one typo apart always share such a key, so a check is a few lookups instead of
  5,000 comparisons. 11.7 s → 0.02 s per 1,000 names, identical results.
- **Tried and rejected: SymSpell's own distance** in place of real edit distance. It would have saved
  12 lines, but it treats a shift (`xab` / `abx`) as one typo, and false alarms rose from 3.0% to 4.6%.
- **Experiments on rule variants** (scratch harness, tuned on OSV reports before July 2026 only):
  two typos for long names caused most false alarms (`google-cloud-dns` vs `google-cloud-kms`,
  `@types/hast` vs `@types/jest`), and so did popular names under 5 letters (`pipx` vs `pipex`).
  One typo and 5+ letters: alert rate 3.0% → 1.4% for 1.2 points of recall. Bigger popular lists
  (10,000 PyPI / 6,000 npm) caught 25–28% instead of 17%, but alerted on 2.3–3.1%, so they lost.
- **Scope confusion.** The one-typo rule lost `babelcli` (2017 typosquat of `@babel/cli`), which our
  own test caught. `@` and `/` now count as separators. That flagged legitimate migrations
  (`babel-traverse` → `@babel/traverse`, `koa-router` → `@koa/router`), so the exact `x-y` ↔ `@x/y`
  pattern is exempt. **Score 51.70.**
- **Unicode's official lookalike table.** All disguises were *detected*, but only 89% were read back
  correctly: our hand-made table knew 16 Cyrillic and Greek letters, and the benchmark's disguises use
  Unicode's full list (Cherokee, Deseret, mathematical letters...). Shipping `confusables.txt` (UTS #39)
  as a data file took read-back to 99.6%. First attempt made it *worse* (83%): applying the table
  before NFKC normalisation turned a fullwidth `ｍ` into `rn`, which Unicode lists as its lookalike.
- **Malware check for unpinned packages.** OSV answers queries without a version with every advisory
  for the package. Malware reports cover every version, so unpinned dependencies are now checked for
  malware too; before, anything without `==` was never checked at all.
- **Popularity lists ship as data files** (`data/`), like a spell checker's dictionary, instead of being
  downloaded: 9 fewer lines, the lookalike check works offline, and the first run no longer waits
  ~30 s for npm. **Score 53.28, 291 lines.**
- **The official counter misread our benchmark on Windows.** It recognises test files by the `tests/`
  folder, splitting paths on `\`, while git lists them with `/`; it counted the benchmark as program
  code (492 lines). The benchmark tools are now named `*_test.py`, which it recognises on every OS.

## 19 Dec: improvement loop

- **Dependency confusion via `--extra-index-url`.** pip installs the highest version found on *any*
  index, so a public package named like a private one wins. That is how PyTorch's nightly builds pulled
  a fake `torchtriton` from PyPI in December 2022. depwatch now reports the option itself (high), with
  the fix (one `--index-url` that proxies PyPI, or `--require-hashes`). The offline benchmark cannot
  measure this (score unchanged, 53.28); two CLI tests cover it. 297 lines.
- **First letter must match.** Typing studies find first-letter mistakes are rare, while unrelated
  real names often differ exactly there (`yaql` / `yarl`, `kel-python` / `cel-python`). Requiring the
  same first letter cut the alert rate from 1.40% to 1.13% for one point of pair recall: **score
  53.28 → 54.31**, zero extra lines.
- **Measured but not yet added: keyboard adjacency.** Counting a wrong letter as a typo only when it
  is a neighbouring QWERTY key (or a vowel for a vowel) cut the alert rate by another ~30% in the
  scratch harness, but needs about 6 lines; we have 3. Next: free lines, then add it.
- **Freed 4 lines without packing:** `deletions()` only ever deletes one character now (2 lines
  instead of 4), `download()` became a plain function instead of a static method, and one redundant
  `.strip()` moved to the only caller that needed it.
- **Keyboard adjacency.** A single wrong letter now counts as a typo only if it is a neighbouring
  QWERTY key or a vowel for a vowel (swaps, missing and extra letters always count). Unrelated real
  names often differ by one far-apart letter (`pyamg` / `pyaml` is fine, but `requemts` is more likely
  another word than a slip). Alert rate 1.13% → **0.88%**, recall 15.9% → 15.5%: **score 54.31 →
  55.42**. 299 lines by the official counter.
- **Bigger npm list, now affordable.** With the alert rate below 1%, list sizes were re-measured
  (zero-line change): a bigger PyPI list still loses (10,000: alert rate 1.2%), but npm 2,000 → 5,000
  raised pair recall from 15.5% to 20.8% at the same alert rate, because most documented attacks are
  on npm. 8,000 scored a little higher (57.77), but the false-alarm set is the snapshot's names just
  below the list, and at 8,000 only 2,000 of them remain, so part of that gain could be the test set
  shrinking. We took 5,000 and added a guard to the benchmark that fails if a list size leaves fewer
  than 2,000 "just below" names. **Score 55.42 → 57.02.**
- **Oracle fuzz test** (`tests/test_oracle.py`). The fast path (SymSpell index + edit distance) is
  compared with a slow reference that applies the same rules to *every* popular name with a textbook
  edit-distance table. 9,000 random and mutated names on six seeds (PyPI and npm) plus 3,000 random
  string pairs: identical answers. To check the test itself bites, three bugs were planted one at a
  time (index without the separator-free key; deletions skipping the last letter; swaps not counted):
  each one failed the test. The default run uses 400 names per seed to keep `python -m unittest`
  around 20 s; `DEPWATCH_FULL_FUZZ=1` runs the full 1,500.
- **Red-team pass** (`tests/redteam_test.py`): 18 hostile inputs against the real CLI. **5 broke it:**
  1. a `-r` include chain 1,500 files deep crashed (`RecursionError`); after a first fix it *hung*
     instead, because the folder walk re-read every chain from the start. Chains deeper than 50 are
     now refused with a clear message;
  2. a UTF-8 byte-order mark (Windows Notepad writes one) made `requests` look like a hidden-character
     attack, and made a valid `pyproject.toml` unreadable. Files are now decoded as `utf-8-sig`;
  3. JSON nested 100,000 deep crashed the JSON parser. Now reported as unreadable (exit 2);
  4. a 10 MB package name hung the run: the typo index makes one copy per deleted letter, which is
     quadratic. Names over 214 characters (npm's own limit) skip the index;
  5. a corrupted cache file would have crashed every later run. It now counts as "no data".
  Each one is now a permanent unit test. All 18 attacks pass.
- **Edit distance replaced by a linear "exactly one typo?" check.** depwatch only ever asks whether the
  distance is 1, so the full table was unnecessary: skip the shared start, then the rest must match
  after a wrong, missing, extra or swapped letter. 3 lines instead of 10, checked against the textbook
  table on 200,000 random pairs (zero differences) and in the oracle test. That paid for the fixes
  above: **298 lines**, score unchanged at 57.02.
- **More squatter affixes** (`.js`, `js`, `-http`, `-dev`), taken from the documented attacks we still
  missed (`jquery.js`, `mysqljs`, `axios-http`, `pytz3-dev`): pair recall 20.8% → 22.2%, alert rate
  0.88% → 0.92%, **score 57.02 → 57.26**, zero lines. Rejected: `python3-`, `-cli`, `-api` (more false
  alarms than catches) and any digit suffix (same recall as above, more alarms).
- **What the remaining misses are**, for the record: about 20 are one campaign of `js-sha3` variants
  with far-apart letters (`js-sia3`, `zs-sha3`) that the keyboard rule rejects by design; many target
  names under 5 letters (`tar`, `web3`, `bs58`, `gulp`), which the length rule skips by design; and
  semantic swaps (`discord.app`, `libcurl` for `pycurl`) that need word meaning, not spelling.
- **Tried and reverted: the last 0.4% of disguise read-back.** The 7 misses are all characters where
  NFKC normalisation and Unicode's lookalike table disagree: a monospace `𝟷` normalises to `1`, but
  the table lists it as imitating `l` (as it does for `1` itself). Applying the table first fixed those
  7 and broke hundreds, because the table maps a fullwidth hyphen to the Japanese long-vowel mark `ー`.
  These 7 are ambiguous (`1` vs `l`, `I` vs `l`) rather than wrong, so the ordering stays as it was.
  Line of work closed.
- **README and diagrams refreshed** with the current numbers (score 57.26, alert rate 0.9%, pair
  recall 22%, 66% of attacks whose target is in our lists), the new rules, a "How it is tested"
  section and the red-team findings.
- **`package-lock.json` support.** Every package npm actually installed, with exact versions, so the
  dependencies of your dependencies are checked too. Tested on the real 2018 event-stream lockfile
  entries: live OSV flags `flatmap-stream@0.1.1` (the hidden payload) as malware `MAL-2025-20690`.
  Design: lockfile-only packages get the hidden-character and OSV checks but no lookalike or registry
  calls (other maintainers chose them, a project can have thousands, and 0.9% false lookalikes on
  1,000 packages would be ~9 false warnings), and OSV is now queried in batches of 1,000, so a big
  lockfile is no longer "skipped". Lines: the redundant `name @ url` check (URLs are already caught by
  `://`) and three assign-then-test pairs rewritten with `:=` paid for it. **Exactly 300 lines.** Score
  unchanged (57.26): the benchmark measures name checks, not lockfiles; three new tests cover it.
- **Wider fuzzing in the benchmark:** the robustness part now also corrupts `package-lock.json` files
  and a requirements file with a byte-order mark, CRLF line endings and `--extra-index-url`, and writes
  a fifth of all files as UTF-16. 3,000 corruptions, no crashes; score unchanged (57.26).

## 19 Dec: after the loop: integrations, Python lockfiles, release history

The score had been flat for three rounds, so the work moved to things the offline benchmark cannot
measure. Each was checked another way.

- **pre-commit hook and GitHub Action** (`.pre-commit-hooks.yaml`, `action.yml`). Configuration only,
  no counted lines. The hook was run for real with `pre-commit try-repo` on a project with `reqeusts`
  in it: it blocked the commit with the full report. **Problem found:** on Windows the hook failed
  with "Python was not found", because `python3` there is only the Microsoft Store shortcut. pre-commit's
  `script` hooks run the file by its shebang, and a hook with `language: python` would have to install
  depwatch as a package, separated from its `data/` folder. Kept `script`, and the README says
  Windows users should use the Action or run depwatch directly. The Action passes its inputs through
  environment variables, never pasted into the shell script, so a package name cannot inject a
  command. A CI workflow runs the tests on Linux and Windows (Python 3.11 and 3.13) and runs the Action
  on the risky example, which must fail the build.
- **`poetry.lock` and `uv.lock`.** Tested on real files, not just hand-written ones: a `uv.lock`
  generated by `uv lock` (requests, jinja2 and a git dependency) and the `poetry.lock` from Poetry's
  own repository (77 packages, all read). The git dependency and the project itself
  (`source = { virtual = "." }`) are skipped. Packages from a private Poetry index are skipped too:
  a public vulnerability database answering for a private name could be answering about a
  different package.
- **Release history lowers a lookalike (TypoSmart, Jiang et al., 2025).** A lookalike with 10+
  releases and a first release 3+ years ago is now *low* instead of *medium*, with the reason in the
  message. Before keeping it, it was measured against the live registries (`tests/release_history_test.py`): of
  the 55 false alarms on the benchmark's real-package samples, 32 were lowered; of the 183 attacks
  depwatch flags (documented typosquats plus 2,000 OSV malware reports from before the holdout date),
  **none** was. Thresholds were picked once, from the paper's reasoning (squats are deleted or abandoned
  within weeks), not tuned on these numbers. The benchmark score is unchanged at 57.26, because it is
  offline by design.
  - *Considered and dropped:* hiding established lookalikes entirely. A report that silently drops a
    name is harder to trust than one that says "low, and here is why".
- **Lines.** The three features needed 10 lines, and depwatch was at 300. Freed without packing:
  - `pathlib` one-liners replace four `with open(...)` blocks;
  - the OSV link variable became a constant;
  - `--ignore` normalisation went into the filter itself;
  - the candidate keys were inlined;
  - the keyboard table fits on one line;
  - the report counts unpinned packages alongside its other totals.
  
  One merge was tried and reverted: it saved nothing once wrapped. **Exactly 300 again**; 71 tests
  (9 new); red team 18/18.
- **Docs.** The architecture diagram had never listed `package-lock.json`; it now shows all three
  lockfiles and the CI entry points. `docs/demo.svg` is drawn from a real run on the example.

## 20 Dec: field test on 110 real projects, and an independent review

Up to now everything was measured on datasets. This time depwatch ran on the dependency files of 110
well-known repositories (`tests/field_test.py`, list in `tests/data/field_repos.txt`), cloned sparsely
so that only dependency files were downloaded. Full write-up: [FIELD_TEST.md](FIELD_TEST.md).

- **The first run was embarrassing: 373 "malware" findings.** Nearly all were unpinned `axios`,
  `debug`, `react-hook-form`, `eslint-config-prettier`... OSV does have malware reports for those
  names, but for single hijacked releases (axios 0.30.4 and 1.14.1, debug 4.4.2), listed by version.
  depwatch treated any `MAL-` report on an unpinned package as covering every version, which is only
  true for fake packages (OSV marks those `"introduced": "0"`). Now an unpinned package only counts
  reports of that second kind, fetched once per report and cached; pinned and locked versions are
  checked exactly as before. 373 → 26, and the 26 are real.
- **The same bug, found independently.** Gemini (in Antigravity), asked to test depwatch on its own,
  picked 12 student-club repositories from Pune colleges and reported the same false malware alarms,
  plus a `requirements.txt` in UTF-16 (what Windows PowerShell writes for `pip freeze >`), which
  depwatch rejected. Both checked by hand against OSV and the file's bytes, both fixed. Its other
  points: the "pin with pip freeze" hint showed on JavaScript-only projects (reworded) and `yarn.lock`
  is common (true; not added, see below).
- **`catalog:` (pnpm)** in Ghost, n8n and supabase: `"@typescript/native": "catalog:"` is an alias
  defined in `pnpm-workspace.yaml`, and depwatch reported the alias as a missing package 98 times.
  Now skipped like `workspace:`.
- **Advisories are not flaws.** Checking "jinja2 2.4.1 has 18 known vulnerabilities" by hand: 9 flaws,
  each filed as GHSA and PYSEC. Counting distinct flaws would need one request per advisory; the
  message now says "named in 18 OSV advisories", which is what we actually know.
- **A real catch.** Strapi has an internal workspace package named `vitest-config`; in March 2026 a
  malicious package with that name appeared on public npm (OSV MAL-2026-1487). depwatch flagged all
  25 places Strapi uses it. Also real: PyTorch's TPU requirements use `--extra-index-url`, and NodeGoat
  locks a compromised `fsevents`.
- **Not fixed, written down instead:** `yarn.lock` / `pnpm-lock.yaml` (31 of 110 repositories lock npm
  packages only that way; a reader would cost more lines than we have), test fixtures and templates
  read as real files, requirements kept as `requirements/base.txt` (Salt), and the "unmaintained"
  check producing 64% of all findings (low severity, so it never fails a build by default).
- **Lines.** The malware rule and UTF-16 reading needed 4 lines. Freed without packing: the
  dependency-confusion and unpinned-package messages were reworded to fit fewer lines, the typo index
  loop became one loop over pairs, and the npm lockfile reader checks its JSON in the same statement
  that reads it. **300 again; 79 tests (8 new); red team 18/18; benchmark unchanged at 57.26.**
- **Field-test tooling bugs, for the record:** the sparse checkout first missed `-r` targets in
  `requirements/` folders (3 repositories reported unreadable files that exist), and searxng could not
  be checked out on Windows because it contains a path Windows cannot create. Both fixed in the script; the
  results published are from the run after those fixes.
