# Checking depwatch in five minutes

A guide for judges: what to run, and where the evidence for each criterion is. Everything needs only
Python 3.11+ and git; no account, key or install.

## Try it (1 minute)

```
git clone https://github.com/NikPihu/depwatch
cd depwatch
python depwatch.py examples/risky-project     # 25 findings, exit code 1
python depwatch.py path/to/any/project        # your own project, or one you have checked out
python -m unittest                            # 79 tests, no network needed (~30 s)
```

`examples/risky-project` holds real malicious and typosquatted names on purpose: do not install it.

## Where to look, by criterion

| Criterion | Evidence |
|---|---|
| **Functionality** (30%) | [FIELD_TEST.md](FIELD_TEST.md): run on 110 well-known repositories (57,035 packages, median 6.2 s each, no crashes), including a real dependency-confusion attack it flagged on Strapi; every lookalike checked by hand. The GitHub Action and pre-commit hook ([README](README.md#in-ci-and-before-every-commit)) and this repository's [CI](https://github.com/NikPihu/depwatch/actions), which runs the Action on the risky example and checks that the build fails. |
| **Discipline mastery** (30%) | One file, [`depwatch.py`](depwatch.py): 300 lines by the official `sprint_count.py`, no line over 120 characters, standard library only (`tomllib`, `urllib`, `concurrent.futures`, `unicodedata`...). The [DEVLOG](DEVLOG.md) records every time we went over and what we cut to get back, without packing lines; ideas that would not fit are listed as limitations rather than squeezed in. |
| **Code quality** (20%) | 79 unit tests (`python -m unittest`); a red-team script with 18 hostile inputs (`python -m tests.redteam_test`); an oracle test that compares the fast typo index with a textbook edit distance on 9,000 names; a benchmark on real attack data (`python -m tests.benchmark_test`, score 57.26/100, offline). Every bug found is a test. Broken files never crash a run; an incomplete scan exits 2 so CI never reads "could not check" as "all clear". |
| **Innovation** (20%) | Unicode's official confusables table (UTS #39) to read disguised names back (`rеquests` with a Cyrillic `е`); a SymSpell deletion index so a name is checked against 10,000 popular names in a few dictionary lookups; keyboard-adjacency and first-letter rules measured on real data; registry release history to lower lookalikes that are long-established projects (after TypoSmart, 2025); malware reports applied only to the versions they cover. See [README: How it works](README.md#how-it-works). |

## Honest limits

In the README under [Limitations](README.md#limitations): `yarn.lock`, `pnpm-lock.yaml` and
`Pipfile.lock` are not read; vulnerabilities need exact versions; only the 5,000 most popular names
per ecosystem are compared; a folder scan also reads test fixtures. The online checks need network
access (`--offline` uses cached data only).

## Timeline

All code was written during the event (from 18 December 2026, 18:00 UTC); the commit history shows
the build step by step. Planning notes from before kickoff are not in the repository.
