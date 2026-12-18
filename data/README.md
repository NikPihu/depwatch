# depwatch data files

Plain data read by `depwatch.py`. No logic lives here.

| File | What | Source |
|---|---|---|
| `popular-pypi.txt` | 15,000 most downloaded PyPI projects, one per line, most popular first. depwatch compares against the first 5,000 (`TOP` in depwatch.py) | [top-pypi-packages](https://hugovk.dev/top-pypi-packages/), snapshot of 1 Dec 2026 |
| `popular-npm.txt` | 10,000 npm packages with the most direct dependents, most popular first. depwatch uses the first 2,000 | [ecosyste.ms](https://packages.ecosyste.ms), snapshot of 18 Dec 2026 |
| `confusables.txt` | Unicode's official table of lookalike characters (UTS #39, version 18.0.0), used to read disguised names back | [unicode.org](https://www.unicode.org/Public/security/latest/confusables.txt), unmodified |

**Why npm is ranked by direct dependents, not downloads:** download charts are topped by transitive
helpers (`semver`, `ms`, `debug`) that nobody types by hand. Ranked by downloads, `cross-env` was not in
the top 2,000, so the 2017 `crossenv` typosquat went undetected. Direct dependents measure which names
people actually type.

**Why shipped instead of downloaded:** the lookalike check works offline, and the first run does not
wait a minute for the npm list. The cost is that the snapshot ages; popularity changes slowly, and
`python -m tests.build_datasets_test <raw folder>` regenerates both lists from the same sources.
