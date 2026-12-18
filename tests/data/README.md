# Benchmark data

Built by `python -m tests.build_datasets_test <raw folder>` and used by `python -m tests.benchmark_test`.
Nothing here is read by depwatch itself.

| File | What | Source |
|---|---|---|
| `typosquat_pairs.csv.gz` | 509 documented package-confusion attacks on PyPI and npm: malicious name, the package it imitated | Typomind study (Neupane et al., USENIX Security 2023), [ldklab/typomind-release](https://github.com/ldklab/typomind-release), MIT licence |
| `malicious_pypi.csv.gz`, `malicious_npm.csv.gz` | Every package name with an OSV `MAL-` (malicious package) report, with the report date | [OSV.dev](https://osv.dev) data dumps, downloaded 18 Dec 2026 |
| `popular_pypi.csv.gz` | Top 15,000 PyPI projects by downloads, snapshot | [top-pypi-packages](https://hugovk.dev/top-pypi-packages/) |
| `popular_npm.csv.gz` | Top 10,000 npm packages by direct dependents, snapshot | [ecosyste.ms](https://packages.ecosyste.ms) |
| `benign_pypi.csv.gz` | 10,000 random real PyPI projects, excluding popular ones and any with a malware report | PyPI simple index, 18 Dec 2026, seed 2026 |
| `confusables.txt` | Unicode's official list of lookalike characters | [Unicode UTS #39](https://www.unicode.org/reports/tr39/), version 18.0.0 |
| `score_history.csv` | Every recorded benchmark run: commit, score and parts | written by `--record` |
