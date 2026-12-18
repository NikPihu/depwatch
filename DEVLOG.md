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
