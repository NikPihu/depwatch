# Field test: depwatch on 110 well-known projects

We ran depwatch on the real dependency files of 110 public repositories: big applications (Home
Assistant, Sentry, Airflow, VS Code, Mattermost), the libraries most people use (Django, Flask,
FastAPI, React, Next.js, pandas), and 7 projects built to be insecure for security training (OWASP
Juice Shop, NodeGoat, PyGoat). The goal was to see what depwatch says about code people actually
ship, how long it takes, and where it is wrong.

**The field test changed depwatch.** The first run produced 373 "malware" findings on these
projects; almost all were our bug, and it is fixed. Everything below is from the run after the
fixes (depwatch 1.0.0, 20 December 2026), and every number can be checked in
[`tests/data/field_results.json`](tests/data/field_results.json).

## In numbers

| | |
|---|---|
| Repositories | 110 (37 Python apps, 28 Python libraries, 18 JavaScript apps, 20 JavaScript libraries, 7 insecure on purpose) |
| Dependency files read | 5,617 (`requirements*.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `poetry.lock`, `uv.lock`) |
| Packages checked | 57,035 (9,901 different names declared directly; the rest come from lockfiles) |
| Time, first run | 39.5 minutes for all 110; median **6.2 s** per repository; slowest `llama_index` (hundreds of lockfiles), 7.7 minutes |
| Time, second run | 3.9 minutes for all 110 (registry answers cached for a day) |
| Crashes | 0 |
| Exit code at the default `--fail-on medium` | 1 (findings) for 80, 0 for 24, 2 (a file could not be read) for 6 |

Findings after the fixes:

| Check | Findings | What we saw |
|---|--:|---|
| vulnerable | 2,961 | in 77 of the 110 repositories: pinned or locked versions named in OSV advisories |
| unmaintained (low) | 6,643 | 64% of all findings; low severity, so it never fails a build at the default setting |
| deprecated | 344 | mostly real: `request`, `node-sass`, old `@types/*` stubs for packages that now ship their own types |
| missing | 211 | none is a typo; see [What we learnt](#what-we-learnt) |
| withdrawn | 151 | yanked PyPI versions and deprecated npm versions still pinned |
| lookalike | 68 | 55 different names, **all legitimate**; 39 lowered to low by their release history |
| malware | 26 | both cases real, see below |
| hidden-characters | 9 | template placeholders such as `{{crewai_dependency}}`, not attacks |
| dependency-confusion | 1 | PyTorch's TPU requirements file, see below |

![Bar chart: malware findings fell from 373 to 26, missing from 309 to 211 and lookalike from 135 to 68 after the fixes the field test led to](docs/field-test.svg)

## What it found that matters

- **A dependency-confusion attack on Strapi's internal package name.** Strapi's monorepo contains a
  package called `vitest-config`, used by 25 of its packages. In March 2026 someone published a
  package with the same name on public npm, carrying a preinstall script that collected system
  information and sent it to a Discord webhook (OSV
  [MAL-2026-1487](https://osv.dev/vulnerability/MAL-2026-1487)); npm has since replaced it with a
  security holding package. Strapi's workspace setup should resolve its own copy, so normal installs
  were most likely not affected, but this is exactly the attack Alex Birsan described in 2021, aimed at a real
  project, and depwatch flagged it from the name alone.
- **The PyTorch pattern, in PyTorch.** `.ci/docker/common/requirements_tpu.txt` in pytorch/pytorch
  uses `--extra-index-url`, the setting that let a fake `torchtriton` into PyTorch nightly builds
  in December 2022. Here it points at Google's JAX registry for TPU builds; the risk is the same
  if a public package ever takes one of those names.
- **Malicious `fsevents` in NodeGoat.** Its lockfile installs `fsevents` 1.2.9; versions before
  1.2.11 downloaded binaries from a storage location that was later taken over (OSV
  [MAL-2023-462](https://osv.dev/vulnerability/MAL-2023-462)).
- **The training apps light up as they should.** NodeGoat: 138 vulnerable pins, Juice Shop 62,
  PyGoat 76, dvws-node 38, Vulnerable-Flask-App 14, DVNA 2. The exception is dvpwa, whose pinned
  versions have no OSV advisories; it only gets "unmaintained" warnings.
- **Big projects carry old pins.** Most "vulnerable" findings sit in lockfiles of examples,
  integrations and docs sites (`llama_index`: 646, across hundreds of integration packages;
  `dagster`: 215; `mattermost`: 156). An advisory on a pinned version is a reason to look, not
  proof of an exploitable hole.

## Where depwatch was wrong, and what we changed

| Problem | How we found it | Fix |
|---|---|---|
| Every project using `axios`, `debug` or `react-hook-form` without an exact version was told it had **malware**: 373 findings, of which 347 went away once the report's scope was respected | first field-test run; independently, a review of 12 student projects (below) | OSV lists hijacked releases of real packages (axios 1.14.1, debug 4.4.2) one by one, and fake packages as "every version". Without an exact version, only the second kind now counts. A pinned or locked bad version is still caught. |
| `"@typescript/native": "catalog:"` (pnpm) reported as a missing package in Ghost, n8n and supabase: 98 findings | reading the "missing" findings by hand | `catalog:` points at a version set elsewhere (`pnpm-workspace.yaml`), like `workspace:`; it is skipped |
| `requirements.txt` saved by Windows PowerShell (`pip freeze > requirements.txt` writes UTF-16) could not be read | the student-project review | UTF-16 with a byte-order mark is read |
| "jinja2 2.4.1 has 18 known vulnerabilities": it has 9; OSV files each under a GHSA and a PYSEC id | checking one finding by hand | the report now says "named in 18 OSV advisories" |

All four are now unit tests. depwatch is still 300 lines.

## What we learnt

- **Check the shape of the data, not just its presence.** "OSV has a malware report for this name"
  sounded like enough for a package without a version. It is not: famous packages such as `debug`
  (2025) and `axios` (2026) had single releases hijacked, and OSV's reports name those releases.
- **Most noise comes from scanning everything in a repository.** depwatch walks the whole tree, so
  it also reads test fixtures that are broken on purpose (`eslint`, `prisma`, `poetry`: the 6 exit
  code 2 results), project templates with `{{placeholders}}` (`crewAI`, `autogen`), and fixture
  packages that are never installed. Pointing it at the application folder avoids this.
- **"Missing" names are mostly the project's own packages.** Of the 211: 164 are workspace members of the same repository (uv workspaces, Poetry path
  dependencies, npm workspaces), 33 are in fixtures or templates, and 14 are unpublished names under a
  scope the company owns (`@databricks/...`, `@kong/...`) or models installed from a URL. None is a
  typo. An unregistered internal name is still a real risk with pip, which ignores
  `[tool.uv.sources]`; the Strapi case shows attackers do look for them.
- **The lookalike check is quiet on real code.** 55 of 9,901 different direct names were flagged
  (0.56%), all of them real packages. The release-history rule lowered 39 to low, leaving 16 at
  medium: 0.16% of names would fail a build. Examples: `sanix` / `sanic`, `pypd` / `pypdf`,
  `crispy-bootstrap4` / `crispy-bootstrap5`.
- **"Unmaintained" is the loudest check.** It is 64% of all findings. It stays low severity: a
  finished, stable package is not a risk by itself.
- **JavaScript lockfiles are often ones we cannot read.** 31 of the 110 repositories lock their npm
  packages only with `yarn.lock` or `pnpm-lock.yaml`, so their transitive npm dependencies got no
  vulnerability check. This is the biggest gap for real projects.
- **Some projects name their files differently.** Salt keeps its requirements in
  `requirements/*.txt` (no `requirements` in the file name), so a folder scan finds nothing to check;
  `depwatch.py requirements/base.txt` works.

## On every commit

What would a depwatch check on every commit have shown over a project's life?
`tests/history_test.py` runs it on every past version of one dependency file. Two projects that pin
exact versions:

![Step chart: pinned packages named in an OSV advisory at each commit. netbox, 234 commits from 2016 to 2026, rises to 13 and falls to 1 by December 2026; stable-diffusion-webui, 63 commits from 2022 to July 2024, climbs from 5 to 10 and stops there](docs/history.svg)

- **netbox** (234 commits to `requirements.txt` since 2016) upgrades regularly: the count rises as
  advisories are published for the versions it pins and falls back each time it upgrades; in
  December 2026 one package is left. In 2017 and part of 2018 it used version ranges, which depwatch
  cannot check for vulnerabilities, so the line drops to zero for the wrong reason; the shaded band
  marks it.
- **stable-diffusion-webui** (63 commits to `requirements_versions.txt`) has not changed that file
  since July 2024 and still pins 10 packages named in OSV advisories.
- This uses what OSV knows **today**. An advisory published after a commit could not have been
  known at that commit, so this measures exposure over time, not mistakes by the maintainers.

Reproduce: `python -m tests.history_test netbox-community/netbox requirements.txt`.

## An independent review

We asked a second AI assistant (Gemini, in Antigravity) to test depwatch without our help. It
chose 12 public repositories of student clubs at colleges in Pune (IIIT Pune, PICT, VIT Pune), ran
depwatch on each, and reported two bugs: the false malware alarms on unpinned `axios`, `debug` and
`react-hook-form` (10 findings in 10 repositories), and a UTF-16 `requirements.txt` that depwatch
could not read. Both were real and both are fixed; on the same 12 repositories depwatch now reports
0 false malware alarms and reads the UTF-16 file (233 packages instead of 0). This was an automated
review, not user feedback; field reports from people are collected through the
[issue form](https://github.com/NikPihu/depwatch/issues/new?template=field-report.yml).

## Reproduce it

```
python -m tests.field_test          # needs git and the network; ~40 minutes the first time
```

Each repository is cloned shallowly with only its dependency files checked out (sparse checkout,
no source code), at the commit linked in the tables below, and scanned exactly as
`python depwatch.py <folder>` would scan it. The list is
[`tests/data/field_repos.txt`](tests/data/field_repos.txt). Results will drift as OSV publishes new
advisories and projects update.

## Every repository

"First run" is the time with an empty cache, including all network calls. Exit is what CI would see
at the default `--fail-on medium`.

### Python applications (37)

| Repository | Files | Packages | High | Medium | Low | First run | Exit |
|---|--:|--:|--:|--:|--:|--:|:-:|
| [home-assistant/core](https://github.com/home-assistant/core/tree/34986573fe7d) | 12 | 1,291 | 2 | 5 | 319 | 95 s | 1 |
| [getsentry/sentry](https://github.com/getsentry/sentry/tree/d32c7bad3a0b) | 17 | 482 | 0 | 4 | 59 | 55 s | 1 |
| [apache/airflow](https://github.com/apache/airflow/tree/e0f3eaf193cc) | 165 | 1,372 | 40 | 4 | 99 | 88 s | 1 |
| [apache/superset](https://github.com/apache/superset/tree/4334c8f3c16a) | 43 | 2,532 | 2 | 2 | 208 | 60 s | 1 |
| [netbox-community/netbox](https://github.com/netbox-community/netbox/tree/f0529b568727) | 5 | 98 | 1 | 2 | 13 | 6.2 s | 1 |
| [odoo/odoo](https://github.com/odoo/odoo/tree/3e4390e459c3) | 3 | 54 | 19 | 0 | 13 | 3.0 s | 1 |
| [saltstack/salt](https://github.com/saltstack/salt/tree/e25996f4fcc9) | 1 | 0 | 0 | 0 | 0 | 0.0 s | 0 |
| [openedx/edx-platform](https://github.com/openedx/edx-platform/tree/03afd5e2ec3b) | 12 | 1,534 | 33 | 4 | 83 | 20 s | 1 |
| [zulip/zulip](https://github.com/zulip/zulip/tree/195f97894e70) | 4 | 519 | 13 | 0 | 77 | 16 s | 1 |
| [PostHog/posthog](https://github.com/PostHog/posthog/tree/91bf421c3992) | 201 | 2,049 | 120 | 27 | 251 | 152 s | 1 |
| [paperless-ngx/paperless-ngx](https://github.com/paperless-ngx/paperless-ngx/tree/75ae37b0a078) | 5 | 320 | 0 | 0 | 14 | 13 s | 0 |
| [mitmproxy/mitmproxy](https://github.com/mitmproxy/mitmproxy/tree/484d8a5b4f13) | 4 | 845 | 44 | 0 | 9 | 6.3 s | 1 |
| [open-webui/open-webui](https://github.com/open-webui/open-webui/tree/8f8ff29b4c6e) | 6 | 1,451 | 67 | 1 | 22 | 16 s | 1 |
| [AUTOMATIC1111/stable-diffusion-webui](https://github.com/AUTOMATIC1111/stable-diffusion-webui/tree/82a973c04367) | 6 | 44 | 13 | 0 | 19 | 4.1 s | 1 |
| [comfyanonymous/ComfyUI](https://github.com/comfyanonymous/ComfyUI/tree/3c786618c44d) | 3 | 39 | 0 | 0 | 1 | 2.7 s | 0 |
| [freqtrade/freqtrade](https://github.com/freqtrade/freqtrade/tree/ed362aad6d9c) | 10 | 92 | 1 | 2 | 11 | 3.4 s | 1 |
| [searxng/searxng](https://github.com/searxng/searxng/tree/7338ddb4683a) | 6 | 298 | 1 | 0 | 10 | – | 1 |
| [readthedocs/readthedocs.org](https://github.com/readthedocs/readthedocs.org/tree/6bf287910ec9) | 1 | 119 | 2 | 2 | 22 | 0.0 s | 1 |
| [internetarchive/openlibrary](https://github.com/internetarchive/openlibrary/tree/b6959276a297) | 9 | 739 | 2 | 0 | 10 | 6.8 s | 1 |
| [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks/tree/427f639060ee) | 2 | 25 | 0 | 0 | 1 | 1.1 s | 0 |
| [CTFd/CTFd](https://github.com/CTFd/CTFd/tree/0cead44aa696) | 5 | 136 | 15 | 1 | 19 | 4.1 s | 1 |
| [DefectDojo/django-DefectDojo](https://github.com/DefectDojo/django-DefectDojo/tree/279118d3e4b5) | 6 | 399 | 3 | 2 | 23 | 4.9 s | 1 |
| [saleor/saleor](https://github.com/saleor/saleor/tree/32422bc0e03e) | 4 | 445 | 13 | 0 | 21 | 5.1 s | 1 |
| [wagtail/wagtail](https://github.com/wagtail/wagtail/tree/da0145e1c1dd) | 7 | 1,334 | 59 | 0 | 24 | 9.4 s | 1 |
| [mealie-recipes/mealie](https://github.com/mealie-recipes/mealie/tree/6c20729e6510) | 4 | 205 | 2 | 0 | 13 | 4.6 s | 1 |
| [getredash/redash](https://github.com/getredash/redash/tree/4b6a2fad4c30) | 5 | 361 | 26 | 3 | 75 | 6.4 s | 1 |
| [mlflow/mlflow](https://github.com/mlflow/mlflow/tree/6bc8843f4a9f) | 42 | 2,506 | 155 | 15 | 116 | 49 s | 1 |
| [streamlit/streamlit](https://github.com/streamlit/streamlit/tree/0d89fe107991) | 24 | 358 | 0 | 1 | 54 | 14 s | 1 |
| [gradio-app/gradio](https://github.com/gradio-app/gradio/tree/9482133f6e64) | 199 | 451 | 16 | 3 | 61 | 27 s | 1 |
| [Significant-Gravitas/AutoGPT](https://github.com/Significant-Gravitas/AutoGPT/tree/4fe1e32e4814) | 14 | 641 | 74 | 3 | 36 | 26 s | 1 |
| [HumanSignal/label-studio](https://github.com/HumanSignal/label-studio/tree/a773baa200e3) | 18 | 393 | 2 | 12 | 76 | 13 s | 1 |
| [vllm-project/vllm](https://github.com/vllm-project/vllm/tree/f990bbe307ff) | 6 | 10 | 0 | 0 | 1 | 1.5 s | 0 |
| [dagster-io/dagster](https://github.com/dagster-io/dagster/tree/8ba0d556ebf1) | 348 | 2,312 | 310 | 18 | 140 | 117 s | 1 |
| [PrefectHQ/prefect](https://github.com/PrefectHQ/prefect/tree/06be0ba86dda) | 31 | 1,635 | 11 | 22 | 53 | 16 s | 1 |
| [pretix/pretix](https://github.com/pretix/pretix/tree/88daa75315c5) | 5 | 424 | 4 | 2 | 17 | 5.1 s | 1 |
| [certbot/certbot](https://github.com/certbot/certbot/tree/95e7f398fffd) | 23 | 222 | 4 | 0 | 42 | 8.2 s | 1 |
| [ansible/ansible](https://github.com/ansible/ansible/tree/8d6e64f2b9fe) | 7 | 11 | 0 | 0 | 2 | 1.4 s | 0 |

### Python libraries and frameworks (28)

| Repository | Files | Packages | High | Medium | Low | First run | Exit |
|---|--:|--:|--:|--:|--:|--:|:-:|
| [django/django](https://github.com/django/django/tree/75c356457b9c) | 5 | 21 | 0 | 0 | 1 | 3.4 s | 0 |
| [pallets/flask](https://github.com/pallets/flask/tree/49943b5a9441) | 6 | 93 | 10 | 1 | 11 | 2.4 s | 1 |
| [fastapi/fastapi](https://github.com/fastapi/fastapi/tree/48f3584d8bf2) | 2 | 166 | 0 | 0 | 3 | 2.8 s | 0 |
| [psf/requests](https://github.com/psf/requests/tree/76dfda3dbbe3) | 3 | 20 | 0 | 0 | 3 | 1.8 s | 0 |
| [encode/httpx](https://github.com/encode/httpx/tree/e347fb5e93b9) | 2 | 27 | 3 | 1 | 3 | 1.3 s | 1 |
| [pydantic/pydantic](https://github.com/pydantic/pydantic/tree/779f9c03144d) | 11 | 178 | 8 | 1 | 1 | 2.8 s | 1 |
| [langchain-ai/langchain](https://github.com/langchain-ai/langchain/tree/e05f625e5719) | 44 | 423 | 5 | 0 | 15 | 16 s | 1 |
| [run-llama/llama_index](https://github.com/run-llama/llama_index/tree/7735c135639c) | 1315 | 1,306 | 646 | 8 | 1363 | 460 s | 1 |
| [python-poetry/poetry](https://github.com/python-poetry/poetry/tree/3e3f1827b91d) | 115 | 107 | 30 | 0 | 44 | 4.7 s | 2 |
| [pandas-dev/pandas](https://github.com/pandas-dev/pandas/tree/4df45fc08a4d) | 2 | 87 | 0 | 0 | 15 | 4.3 s | 0 |
| [scikit-learn/scikit-learn](https://github.com/scikit-learn/scikit-learn/tree/3426b1c6a974) | 3 | 13 | 0 | 0 | 1 | 2.0 s | 0 |
| [numpy/numpy](https://github.com/numpy/numpy/tree/13e23cf43bda) | 1 | 43 | 0 | 0 | 3 | 2.7 s | 0 |
| [matplotlib/matplotlib](https://github.com/matplotlib/matplotlib/tree/3455bfaeaf50) | 2 | 56 | 0 | 0 | 5 | 3.2 s | 0 |
| [scrapy/scrapy](https://github.com/scrapy/scrapy/tree/585bfeca02fe) | 1 | 48 | 0 | 0 | 4 | 3.4 s | 0 |
| [celery/celery](https://github.com/celery/celery/tree/0e500e09c40a) | 2 | 3 | 0 | 0 | 0 | 3.0 s | 0 |
| [pytorch/pytorch](https://github.com/pytorch/pytorch/tree/93a9c06b318d) | 18 | 228 | 7 | 0 | 16 | 15 s | 1 |
| [Textualize/rich](https://github.com/Textualize/rich/tree/7d1483398fac) | 3 | 56 | 2 | 0 | 2 | 1.2 s | 1 |
| [Textualize/textual](https://github.com/Textualize/textual/tree/f69e7d783f28) | 3 | 111 | 17 | 0 | 4 | 3.0 s | 1 |
| [python/mypy](https://github.com/python/mypy/tree/98e4441b7fe0) | 9 | 14 | 0 | 0 | 0 | 1.2 s | 0 |
| [pypa/pip](https://github.com/pypa/pip/tree/4a5856756699) | 21 | 34 | 0 | 0 | 1 | 1.8 s | 0 |
| [pytest-dev/pytest](https://github.com/pytest-dev/pytest/tree/a42181f9641b) | 4 | 54 | 6 | 0 | 7 | 3.2 s | 1 |
| [psf/black](https://github.com/psf/black/tree/c518f0f3ee40) | 5 | 32 | 0 | 0 | 3 | 4.0 s | 0 |
| [microsoft/autogen](https://github.com/microsoft/autogen/tree/8390985108cb) | 23 | 560 | 92 | 1 | 15 | 13 s | 2 |
| [crewAIInc/crewAI](https://github.com/crewAIInc/crewAI/tree/642b1ad6ab69) | 15 | 517 | 17 | 1 | 11 | 5.2 s | 2 |
| [browser-use/browser-use](https://github.com/browser-use/browser-use/tree/68dd14f0b520) | 2 | 87 | 1 | 0 | 1 | 1.5 s | 1 |
| [yt-dlp/yt-dlp](https://github.com/yt-dlp/yt-dlp/tree/5069ada7332a) | 2 | 56 | 0 | 0 | 0 | 1.7 s | 0 |
| [Lightning-AI/pytorch-lightning](https://github.com/Lightning-AI/pytorch-lightning/tree/a90b8516bb06) | 6 | 15 | 0 | 0 | 0 | 1.4 s | 0 |
| [huggingface/transformers](https://github.com/huggingface/transformers/tree/791cf625d1d4) | 2 | 1 | 1 | 0 | 0 | 2.5 s | 1 |

### JavaScript applications (18)

| Repository | Files | Packages | High | Medium | Low | First run | Exit |
|---|--:|--:|--:|--:|--:|--:|:-:|
| [microsoft/vscode](https://github.com/microsoft/vscode/tree/281d13b6dbb0) | 133 | 340 | 4 | 12 | 142 | 38 s | 1 |
| [immich-app/immich](https://github.com/immich-app/immich/tree/5b14411764a7) | 18 | 359 | 4 | 1 | 44 | 17 s | 1 |
| [bitwarden/clients](https://github.com/bitwarden/clients/tree/f16227fe3714) | 65 | 2,159 | 65 | 7 | 41 | 31 s | 1 |
| [mattermost/mattermost](https://github.com/mattermost/mattermost/tree/041ed724b780) | 21 | 2,751 | 156 | 16 | 88 | 30 s | 1 |
| [jitsi/jitsi-meet](https://github.com/jitsi/jitsi-meet/tree/579e2d4d0015) | 7 | 1,842 | 86 | 16 | 72 | 21 s | 1 |
| [Kong/insomnia](https://github.com/Kong/insomnia/tree/ab9dd5e3c389) | 17 | 2,291 | 104 | 9 | 68 | 20 s | 1 |
| [mastodon/mastodon](https://github.com/mastodon/mastodon/tree/404178eb7d9a) | 2 | 156 | 0 | 3 | 52 | 5.0 s | 1 |
| [excalidraw/excalidraw](https://github.com/excalidraw/excalidraw/tree/9743fa54f920) | 14 | 116 | 11 | 3 | 39 | 8.8 s | 1 |
| [TryGhost/Ghost](https://github.com/TryGhost/Ghost/tree/76f6a366ac67) | 70 | 307 | 2 | 5 | 55 | 36 s | 1 |
| [strapi/strapi](https://github.com/strapi/strapi/tree/fcb9e0efa4a2) | 71 | 391 | 46 | 21 | 198 | 67 s | 1 |
| [n8n-io/n8n](https://github.com/n8n-io/n8n/tree/0caa2266801a) | 140 | 375 | 12 | 19 | 78 | 45 s | 1 |
| [supabase/supabase](https://github.com/supabase/supabase/tree/0ceff90b31ed) | 74 | 549 | 29 | 25 | 167 | 42 s | 1 |
| [grafana/grafana](https://github.com/grafana/grafana/tree/245bff35ca89) | 30 | 410 | 0 | 13 | 144 | 117 s | 1 |
| [outline/outline](https://github.com/outline/outline/tree/cd3e1218f0a4) | 1 | 259 | 0 | 3 | 59 | 11 s | 1 |
| [RocketChat/Rocket.Chat](https://github.com/RocketChat/Rocket.Chat/tree/10a1f0b412b1) | 114 | 534 | 26 | 44 | 230 | 34 s | 1 |
| [discourse/discourse](https://github.com/discourse/discourse/tree/caa0adc8fb0d) | 60 | 194 | 0 | 0 | 28 | 16 s | 0 |
| [freeCodeCamp/freeCodeCamp](https://github.com/freeCodeCamp/freeCodeCamp/tree/674536747af4) | 16 | 244 | 11 | 4 | 84 | 22 s | 1 |
| [hoppscotch/hoppscotch](https://github.com/hoppscotch/hoppscotch/tree/f690151d3f26) | 15 | 273 | 32 | 13 | 92 | 22 s | 1 |

### JavaScript libraries and frameworks (20)

| Repository | Files | Packages | High | Medium | Low | First run | Exit |
|---|--:|--:|--:|--:|--:|--:|:-:|
| [vercel/next.js](https://github.com/vercel/next.js/tree/b1679ee0ad73) | 662 | 905 | 107 | 60 | 381 | 144 s | 1 |
| [facebook/react](https://github.com/facebook/react/tree/b8346a23d1f3) | 117 | 910 | 58 | 24 | 176 | 17 s | 1 |
| [expressjs/express](https://github.com/expressjs/express/tree/43fca52d28a4) | 1 | 44 | 1 | 1 | 11 | 1.6 s | 1 |
| [nestjs/nest](https://github.com/nestjs/nest/tree/5c944ceeb8ed) | 57 | 1,275 | 33 | 11 | 188 | 21 s | 1 |
| [angular/angular](https://github.com/angular/angular/tree/8fcdd696dbbd) | 95 | 519 | 23 | 5 | 94 | 20 s | 2 |
| [sveltejs/svelte](https://github.com/sveltejs/svelte/tree/c4f34d14653d) | 4 | 52 | 0 | 0 | 8 | 4.8 s | 0 |
| [vuejs/core](https://github.com/vuejs/core/tree/f6d7e14af7f5) | 22 | 65 | 0 | 1 | 13 | 3.0 s | 1 |
| [webpack/webpack](https://github.com/webpack/webpack/tree/1f17a54f0ff4) | 195 | 908 | 29 | 2 | 103 | 18 s | 1 |
| [eslint/eslint](https://github.com/eslint/eslint/tree/096cd5280cfc) | 32 | 116 | 0 | 0 | 27 | 5.0 s | 2 |
| [prettier/prettier](https://github.com/prettier/prettier/tree/a2661b5089a1) | 43 | 183 | 0 | 2 | 40 | 8.6 s | 1 |
| [mermaid-js/mermaid](https://github.com/mermaid-js/mermaid/tree/238386f47faf) | 88 | 133 | 19 | 10 | 10 | 10 s | 1 |
| [twbs/bootstrap](https://github.com/twbs/bootstrap/tree/b87c05a08ff3) | 2 | 1,009 | 6 | 1 | 7 | 4.5 s | 1 |
| [axios/axios](https://github.com/axios/axios/tree/5ec9e54666f8) | 13 | 851 | 14 | 0 | 9 | 6.2 s | 1 |
| [socketio/socket.io](https://github.com/socketio/socket.io/tree/14be6b2215da) | 84 | 1,095 | 72 | 9 | 79 | 11 s | 1 |
| [typeorm/typeorm](https://github.com/typeorm/typeorm/tree/a68efbacdfce) | 6 | 87 | 0 | 0 | 15 | 2.5 s | 0 |
| [prisma/prisma](https://github.com/prisma/prisma/tree/abc90cb7e820) | 303 | 135 | 8 | 1 | 19 | 17 s | 2 |
| [microsoft/TypeScript](https://github.com/microsoft/TypeScript/tree/fa381208a351) | 8 | 339 | 5 | 1 | 0 | 3.8 s | 1 |
| [puppeteer/puppeteer](https://github.com/puppeteer/puppeteer/tree/8b83d9f841d2) | 19 | 1,660 | 12 | 1 | 9 | 10 s | 1 |
| [chartjs/Chart.js](https://github.com/chartjs/Chart.js/tree/70b125008842) | 11 | 66 | 0 | 3 | 22 | 2.9 s | 1 |
| [mui/material-ui](https://github.com/mui/material-ui/tree/d68c6fe78b5d) | 58 | 231 | 3 | 2 | 151 | 18 s | 1 |

### Deliberately insecure training apps (7)

| Repository | Files | Packages | High | Medium | Low | First run | Exit |
|---|--:|--:|--:|--:|--:|--:|:-:|
| [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop/tree/2ce4a9b3f6ea) | 4 | 1,380 | 62 | 9 | 36 | 11 s | 1 |
| [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251) | 25 | 48 | 76 | 1 | 14 | 2.3 s | 1 |
| [appsecco/dvna](https://github.com/appsecco/dvna/tree/9ba473add536) | 1 | 19 | 2 | 1 | 9 | 3.2 s | 1 |
| [we45/Vulnerable-Flask-App](https://github.com/we45/Vulnerable-Flask-App/tree/b6a4f97afd46) | 1 | 28 | 14 | 0 | 7 | 1.6 s | 1 |
| [anxolerd/dvpwa](https://github.com/anxolerd/dvpwa/tree/4a8f4a43fafc) | 2 | 20 | 0 | 0 | 11 | 3.0 s | 0 |
| [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat/tree/c5cb68a7084e) | 2 | 804 | 139 | 3 | 19 | 4.7 s | 1 |
| [snoopysecurity/dvws-node](https://github.com/snoopysecurity/dvws-node/tree/4221c04f1329) | 4 | 501 | 38 | 2 | 9 | 3.0 s | 1 |

## Every repository's findings

High and medium findings, grouped by check, for each repository (low findings, which are mostly
*unmaintained*, are counted above but not listed; the full list is in
[`tests/data/field_results.json`](tests/data/field_results.json)).

<details><summary><b>home-assistant/core</b>: 7 high or medium</summary>

- **vulnerable** (2): `orjson==3.13.0`  
  e.g. version 3.13.0 is named in 4 OSV advisories: PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405 ...
- **lookalike** (3): `harbor-python==1.7.0`, `python-xbox==0.4.0`, `sanix==1.0.6`  
  e.g. "harbor-python" is a variant of "harbor" (#1316 most popular on PyPI)
- **deprecated** (2): `oauth2client==4.1.3`, `discogs-client==2.3.0`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>getsentry/sentry</b>: 4 high or medium</summary>

- **withdrawn** (1): `react-grid-layout==1.5.3`  
  e.g. version 1.5.3 was withdrawn: Ships stray files that were never in the repo: an ip_fetcher binary and its curl-sample source (1.5.0-1.5.3), plus a yarn-error.log
- **deprecated** (3): `@types/history`, `@types/react-grid-layout`  
  e.g. deprecated: This is a stub types definition. history provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>apache/airflow</b>: 44 high or medium</summary>

- **hidden-characters** (3): `{%`, `{%=='templated_unit_test'`  
  e.g. name contains U+007B LEFT CURLY BRACKET, U+0025 PERCENT SIGN; it reads as ""
- **vulnerable** (10): `fastapi==0.95.1`, `pyarrow==14.0.1`, `brace-expansion==5.0.9`, `markdown-it==14.3.0`, `minimatch==10.2.6`, `zod==4.4.3`, `fastmcp-slim==4.0.11`, `kerberos==1.3.1`, `orjson==3.13.0`, `soupsieve==2.10`  
  e.g. version 0.95.1 is named in 1 OSV advisory: PYSEC-2024-38
- **missing** (27): `apache-airflow-ctl-tests`, `apache-airflow-dev`, `apache-airflow-docker-tests`, `apache-airflow-helm-chart`, `apache-airflow-kubernetes-tests`, `apache-airflow-scripts`, `apache-airflow-shared-configuration`, `apache-airflow-shared-dagnode`, `apache-airflow-shared-listeners`, `apache-airflow-shared-logging`, `apache-airflow-shared-module-loading`, `apache-airflow-shared-observability` and 9 more  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **deprecated** (2): `@hey-api/client-axios`, `msrestazure`  
  e.g. deprecated: Starting with v0.73.0, this package is bundled directly inside @hey-api/openapi-ts.
- **lookalike** (2): `pytest-timeouts`, `apache-airflow-dev`  
  e.g. "pytest-timeouts" is 1 typo away from "pytest-timeout" (#255 most popular on PyPI)

</details>

<details><summary><b>apache/superset</b>: 4 high or medium</summary>

- **vulnerable** (2): `semver==7.8.5`, `xlsx==0.20.3`  
  e.g. version 7.8.5 is named in 1 OSV advisory: GHSA-rfgr-cjwv-66j6
- **lookalike** (1): `python-backoff`  
  e.g. "python-backoff" is a variant of "backoff" (#238 most popular on PyPI)
- **deprecated** (1): `bleach==6.4.0`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>netbox-community/netbox</b>: 3 high or medium</summary>

- **vulnerable** (1): `social-auth-core==5.2.0`  
  e.g. version 5.2.0 is named in 1 OSV advisory: GHSA-h2r5-x5m7-3935
- **deprecated** (2): `@types/cookie`, `svgwrite==1.4.3`  
  e.g. deprecated: This is a stub types definition. cookie provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>odoo/odoo</b>: 19 high or medium</summary>

- **vulnerable** (19): `idna==3.6`, `Jinja2==3.1.2`, `lxml==5.2.1`, `lxml==5.4.0`, `lxml==6.0.2`, `Pillow==10.2.0`, `Pillow==11.1.0`, `Pillow==12.1.1`, `pyopenssl==24.1.0`, `PyPDF2==2.12.1`, `PyPDF==5.4.0`, `python-ldap==3.4.4` and 7 more  
  e.g. version 3.6 is named in 4 OSV advisories: GHSA-65pc-fj4g-8rjx, GHSA-jjg7-2v4v-x38h, PYSEC-2024-60 ...

</details>

<details><summary><b>openedx/edx-platform</b>: 37 high or medium</summary>

- **vulnerable** (33): `ajv==4.11.8`, `babel-traverse==6.26.0`, `bootstrap==4.0.0`, `cookie==0.4.2`, `cross-spawn==7.0.6`, `diff==7.0.0`, `engine.io==6.6.11`, `glob==7.2.3`, `glob==7.0.6`, `jquery==2.2.4`, `lodash==4.17.23`, `lodash==4.13.1` and 20 more  
  e.g. version 4.11.8 is named in 2 OSV advisories: GHSA-2g4f-4pwh-qvx6, GHSA-v88g-cgmw-v5xw
- **deprecated** (3): `@babel/plugin-proposal-object-rest-spread`, `popper.js`, `jsonfield`  
  e.g. deprecated: This proposal has been merged to the ECMAScript standard and thus this plugin is no longer maintained. Please use @babel/plugin-transform-object-res
- **withdrawn** (1): `bootstrap==4.0.0`  
  e.g. version 4.0.0 was withdrawn: This version of Bootstrap is no longer supported. Please upgrade to the latest version.

</details>

<details><summary><b>zulip/zulip</b>: 13 high or medium</summary>

- **missing** (1): `zulint`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **vulnerable** (12): `django==5.2.18`, `dnspython==2.8.0`, `filelock==4.1.0`, `oauthlib==4.0.0`, `opentelemetry-api==1.45.1`, `pyasn1==0.6.4`, `scrapy==2.19.0`, `social-auth-core==4.9.1`, `soupsieve==2.10`, `tornado==6.5.10`, `twisted==26.4.0`, `wcmatch==8.5.2`  
  e.g. version 5.2.18 is named in 11 OSV advisories: GHSA-2q44-jvmf-fqjp, GHSA-6v66-qxmf-99r3, GHSA-863v-qwvv-xg3r ...

</details>

<details><summary><b>PostHog/posthog</b>: 147 high or medium</summary>

- **vulnerable** (119): `baseline-browser-mapping==2.10.42`, `brace-expansion==1.1.15`, `brace-expansion==2.1.1`, `browserslist==4.28.5`, `cross-spawn==7.0.6`, `glob==7.2.3`, `handlebars==4.7.9`, `js-yaml==3.15.0`, `js-yaml==4.3.0`, `minimatch==9.0.9`, `minimatch==9.0.3`, `semver==6.3.1` and 68 more  
  e.g. version 2.10.42 is named in 1 OSV advisory: GHSA-w5vr-8v7q-w6rv
- **missing** (1): `personhog-proto`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **deprecated** (21): `@octokit/webhooks-types`, `@types/dompurify`, `@types/testing-library__jest-dom`, `@opentelemetry/sdk-trace-node`, `aws-sdk`, `prom-client`, `@types/adm-zip`, `@types/faker`, `@types/ioredis`, `@types/libsodium-wrappers`, `@types/long`, `@types/snowflake-sdk` and 3 more  
  e.g. deprecated: Package no longer supported. Contact Support at https://www.npmjs.com/support for more info.
- **withdrawn** (6): `esbuild-plugin-polyfill-node==0.3.0`, `puppeteer==19.0.0`, `next==15.5.4`, `recharts==2.15.0`  
  e.g. version 0.3.0 was withdrawn: Package no longer supported. Contact Support at https://www.npmjs.com/support for more info.

</details>

<details><summary><b>mitmproxy/mitmproxy</b>: 44 high or medium</summary>

- **vulnerable** (44): `pytest==8.4.2`, `filelock==3.25.0`, `idna==3.11`, `pyasn1==0.6.2`, `pygments==2.19.2`, `setuptools==80.10.2`, `urllib3==2.6.3`, `urwid==3.0.3`, `virtualenv==21.1.0`, `@babel/core==7.28.5`, `@humanfs/node==0.16.6`, `@tootallnate/once==2.0.0` and 31 more  
  e.g. version 8.4.2 is named in 2 OSV advisories: GHSA-6w46-j5rx-g56g, PYSEC-2026-1845

</details>

<details><summary><b>open-webui/open-webui</b>: 68 high or medium</summary>

- **vulnerable** (67): `cryptography==48.0.1`, `anthropic==0.86.0`, `chromadb==1.5.9`, `transformers==5.5.4`, `accelerate==1.13.0`, `datasets==4.0.0`, `pyarrow==20.0.0`, `@sveltejs/adapter-static==3.0.10`, `@sveltejs/kit==2.70.3`, `cookie==0.6.0`, `cross-spawn==7.0.6`, `css-what==6.2.2` and 39 more  
  e.g. version 48.0.1 is named in 6 OSV advisories: GHSA-g6cj-pr64-35w5, GHSA-jwv3-5hgf-82ww, GHSA-m2h6-j472-rp4c ...
- **deprecated** (1): `i18next-parser`  
  e.g. deprecated: Project is deprecated, use i18next-cli instead

</details>

<details><summary><b>AUTOMATIC1111/stable-diffusion-webui</b>: 13 high or medium</summary>

- **vulnerable** (13): `gradio==3.41.2`, `protobuf==3.20.0`, `transformers==4.30.2`, `setuptools==69.5.1`, `fastapi==0.94.0`, `GitPython==3.1.32`, `pytorch_lightning==1.9.4`, `Pillow==9.5.0`, `accelerate==0.21.0`, `diskcache==5.6.3`  
  e.g. version 3.41.2 is named in 77 OSV advisories: GHSA-26jh-r8g2-6fpr, GHSA-279j-x4gx-hfrh, GHSA-34rf-p3r3-58x2 ...

</details>

<details><summary><b>freqtrade/freqtrade</b>: 3 high or medium</summary>

- **vulnerable** (1): `orjson==3.13.0`  
  e.g. version 3.13.0 is named in 4 OSV advisories: PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405 ...
- **deprecated** (2): `mkdocs-material==9.8.2`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>searxng/searxng</b>: 1 high or medium</summary>

- **vulnerable** (1): `css-what==7.0.0`  
  e.g. version 7.0.0 is named in 3 OSV advisories: GHSA-2xp8-p559-r942, GHSA-4x64-245j-54h4, GHSA-9j36-46c5-8qff

</details>

<details><summary><b>readthedocs/readthedocs.org</b>: 4 high or medium</summary>

- **vulnerable** (2): `lxml==6.0.1`, `django==5.2.19`  
  e.g. version 6.0.1 is named in 2 OSV advisories: GHSA-vfmq-68hx-4jfw, PYSEC-2026-87
- **deprecated** (2): `jsonfield==3.2.0`, `click-plugins==1.1.1.2`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>internetarchive/openlibrary</b>: 2 high or medium</summary>

- **vulnerable** (2): `semver==7.8.5`, `ws==8.22.1`  
  e.g. version 7.8.5 is named in 1 OSV advisory: GHSA-rfgr-cjwv-66j6

</details>

<details><summary><b>CTFd/CTFd</b>: 16 high or medium</summary>

- **vulnerable** (15): `Flask==2.2.5`, `Werkzeug==2.2.3`, `pytest==8.4.2`, `python-dotenv==0.21.1`, `mako==1.3.12`, `setuptools==83.0.0`, `werkzeug==2.2.3`, `flask==2.2.5`  
  e.g. version 2.2.5 is named in 2 OSV advisories: GHSA-68rp-wp8r-4726, PYSEC-2026-2151
- **deprecated** (1): `q`  
  e.g. deprecated: You or someone you depend on is using Q, the JavaScript Promise library that gave JavaScript developers strong feelings about promises. They can alm

</details>

<details><summary><b>DefectDojo/django-DefectDojo</b>: 5 high or medium</summary>

- **vulnerable** (3): `glob==7.2.3`, `glob==11.1.0`, `minimatch==10.2.3`  
  e.g. version 7.2.3 is named in 1 OSV advisory: GHSA-c6wh-w8c3-cv3g
- **deprecated** (2): `bleach==6.4.0`, `bleach`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>saleor/saleor</b>: 13 high or medium</summary>

- **vulnerable** (13): `basic-ftp==5.0.5`, `cross-spawn==7.0.6`, `css-what==6.2.2`, `ip-address==10.2.0`, `js-yaml==4.2.0`, `lodash-es==4.17.21`, `picomatch==2.3.1`, `picomatch==4.0.3`, `semver==7.7.2`, `undici==6.21.3`, `undici==7.14.0`, `filelock==4.2.1` and 1 more  
  e.g. version 5.0.5 is named in 7 OSV advisories: GHSA-5pm8-86m8-9m6r, GHSA-5rq4-664w-9x2c, GHSA-6v7q-wjvx-w8wg ...

</details>

<details><summary><b>wagtail/wagtail</b>: 59 high or medium</summary>

- **vulnerable** (59): `@babel/core==7.29.0`, `baseline-browser-mapping==2.9.19`, `brace-expansion==2.0.2`, `brace-expansion==1.1.12`, `browserslist==4.28.1`, `cross-spawn==7.0.6`, `glob==10.5.0`, `glob==7.2.3`, `js-yaml==3.14.2`, `minimatch==9.0.9`, `semver==7.7.4`, `semver==6.3.1` and 36 more  
  e.g. version 7.29.0 is named in 1 OSV advisory: GHSA-4x5r-pxfx-6jf8

</details>

<details><summary><b>mealie-recipes/mealie</b>: 2 high or medium</summary>

- **vulnerable** (2): `orjson==3.13.0`  
  e.g. version 3.13.0 is named in 4 OSV advisories: PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405 ...

</details>

<details><summary><b>getredash/redash</b>: 29 high or medium</summary>

- **vulnerable** (26): `authlib==1.8.0`, `paramiko==3.5.1`, `pymongo==4.18.2`, `semver==3.1.0`, `werkzeug==3.1.8`, `anyio==4.5.2`, `certifi==2026.7.22`, `dnspython==2.8.0`, `filelock==3.32.7`, `fsspec==2025.3.0`, `idna==3.10`, `joserfc==1.7.2` and 9 more  
  e.g. version 1.8.0 is named in 14 OSV advisories: GHSA-6v38-4h7w-rj9h, GHSA-7vr2-2fgp-9w7p, GHSA-8m4g-j4wp-wgcg ...
- **deprecated** (2): `@types/sql-formatter`, `webpack-build-notifier`  
  e.g. deprecated: This is a stub types definition. sql-formatter provides its own type definitions, so you do not need this installed.
- **lookalike** (1): `pypd==1.1.0`  
  e.g. "pypd" is 1 typo away from "pypdf" (#162 most popular on PyPI)

</details>

<details><summary><b>mlflow/mlflow</b>: 170 high or medium</summary>

- **vulnerable** (149): `@babel/core==7.29.0`, `@babel/plugin-transform-modules-systemjs==7.29.0`, `@humanfs/node==0.16.6`, `@swc/html==1.15.24`, `ajv==6.12.6`, `ajv==8.17.1`, `baseline-browser-mapping==2.10.17`, `basic-ftp==5.0.5`, `body-parser==1.20.4`, `brace-expansion==2.0.2`, `brace-expansion==1.1.12`, `browserslist==4.28.2` and 116 more  
  e.g. version 7.29.0 is named in 1 OSV advisory: GHSA-4x5r-pxfx-6jf8
- **missing** (6): `@databricks/config-eslint==1.0.0`, `@databricks/config-jest==1.0.0`, `@databricks/config-prettier==1.0.0`, `@databricks/cypress==0.0.0`, `@databricks/pkgr==1.0.0`, `@databricks/tsconfig==0.0.0`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **deprecated** (13): `@opentelemetry/sdk-trace-base`, `@opentelemetry/sdk-trace-node`, `babel-eslint`, `@types/diff`, `@types/dompurify`, `@types/pako`, `@types/react-resizable`, `eslint-plugin-standard==3.0.1`, `@swc/register`, `@types/glob`  
  e.g. deprecated: Use @opentelemetry/sdk-trace package
- **withdrawn** (2): `qs==6.10.5`, `eslint-loader==2.1.1`  
  e.g. version 6.10.5 was withdrawn: when using stringify with arrayFormat comma, `[]` is appended on single-item arrays. Upgrade to v6.11.0 or downgrade to v6.10.4 to

</details>

<details><summary><b>streamlit/streamlit</b>: 1 high or medium</summary>

- **deprecated** (1): `@types/mapbox-gl`  
  e.g. deprecated: This is a stub types definition. mapbox-gl provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>gradio-app/gradio</b>: 19 high or medium</summary>

- **vulnerable** (16): `esbuild==0.21.5`, `nanoid==3.3.11`, `picomatch==4.0.3`, `postcss==8.5.6`, `rollup==4.52.5`, `source-map-js==1.2.1`, `vite==6.4.1`, `ws==8.18.3`, `gradio_pdf==0.0.7`, `handlebars==4.7.9`, `pillow==12.3.0`, `setuptools==84.0.0` and 4 more  
  e.g. version 0.21.5 is named in 1 OSV advisory: GHSA-67mh-4wv8-2f99
- **deprecated** (3): `crypto-js`, `@types/eventsource`, `@types/testing-library__jest-dom`  
  e.g. deprecated: Active development of CryptoJS has been discontinued. This library is no longer maintained.

</details>

<details><summary><b>Significant-Gravitas/AutoGPT</b>: 77 high or medium</summary>

- **vulnerable** (71): `idna==3.10`, `pygments==2.19.2`, `python-dotenv==1.1.1`, `starlette==0.47.1`, `black==24.10.0`, `bracex==2.6`, `dulwich==0.24.10`, `filelock==3.32.7`, `httplib2==0.31.2`, `mcp==1.26.0`, `mem0ai==1.0.8`, `msgpack==1.1.2` and 51 more  
  e.g. version 3.10 is named in 2 OSV advisories: GHSA-65pc-fj4g-8rjx, PYSEC-2026-215
- **missing** (3): `autogpt-libs`, `en-core-web-sm`, `autogpt-local-executor`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **deprecated** (1): `bleach`  
  e.g. deprecated: marked as inactive
- **withdrawn** (2): `@types/twemoji==13.1.2`, `eslint==8.57.1`  
  e.g. version 13.1.2 was withdrawn: This is a stub types definition. twemoji provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>HumanSignal/label-studio</b>: 14 high or medium</summary>

- **vulnerable** (2): `django-filter==24.3)`, `djangorestframework==3.18.3)`  
  e.g. version 24.3) is named in 2 OSV advisories: GHSA-x7gm-rfgv-w973, PYSEC-2021-64
- **deprecated** (11): `bleach`, `react-beautiful-dnd`, `@babel/plugin-proposal-class-properties`, `@babel/plugin-proposal-nullish-coalescing-operator`, `@babel/plugin-proposal-optional-chaining`, `@babel/plugin-proposal-private-methods`, `rolldown-vite`, `@types/react-window`, `@types/react-window-infinite-loader`  
  e.g. deprecated: marked as inactive
- **lookalike** (1): `shallow-equal`  
  e.g. "shallow-equal" is 1 typo away from "shallowequal" (#3534 most popular on npm)

</details>

<details><summary><b>dagster-io/dagster</b>: 328 high or medium</summary>

- **missing** (95): `buildkite-shared`, `airlift-migration-tutorial`, `dagster-sphinx`, `dagster-test`, `briefing_writer_runtime`, `catalog_coach_runtime`, `risk_reviewer_runtime`, `dagster-k8s-test-infra`, `airlift-federation-tutorial`, `airlift-mwaa-example`, `kitchen-sink`, `perf-harness` and 41 more  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **vulnerable** (215): `filelock==4.2.9`, `pytest==8.3.5`, `pytest==8.4.2`, `apache-airflow==2.11.2`, `apache-airflow-providers-fab==1.5.4`, `apache-airflow-providers-smtp==3.1.0`, `apache-airflow-providers-smtp==3.2.1`, `fastapi==0.1.17`, `flask==2.3.3`, `flask-appbuilder==4.5.4`, `marshmallow==3.23.1`, `semver==3.0.4` and 47 more  
  e.g. version 4.2.9 is named in 30 OSV advisories: GHSA-22wc-j8c9-7gxg, GHSA-386w-3w6q-9c53, GHSA-57mc-wxv7-332q ...
- **deprecated** (17): `getdaft`, `@babel/plugin-proposal-nullish-coalescing-operator`, `@babel/plugin-proposal-optional-chaining`, `@types/lru-cache`, `@types/testing-library__jest-dom`, `subscriptions-transport-ws`, `@babel/plugin-proposal-class-properties`, `@babel/plugin-proposal-private-methods`, `@babel/plugin-proposal-private-property-in-object`, `@types/faker`, `@types/graphql`, `antlr4ng-cli` and 1 more  
  e.g. deprecated: marked as inactive
- **lookalike** (1): `pypd`  
  e.g. "pypd" is 1 typo away from "pypdf" (#162 most popular on PyPI)

</details>

<details><summary><b>PrefectHQ/prefect</b>: 33 high or medium</summary>

- **vulnerable** (11): `glob==13.0.6`, `minimatch==10.2.5`, `minimatch==10.2.6`, `semver==7.8.5`, `semver==6.3.1`, `ws==8.21.1`, `glob==7.2.3`, `minimatch==9.0.9`, `semver==7.6.0`, `setuptools==80.10.2`  
  e.g. version 13.0.6 is named in 3 OSV advisories: GHSA-3g3m-2fjr-6pw4, GHSA-c6wh-w8c3-cv3g, GHSA-qxr8-q827-836c
- **deprecated** (21): `mkdocs-material`, `fontfaceobserver`, `lodash.isequal`  
  e.g. deprecated: marked as inactive
- **lookalike** (1): `typsht`  
  e.g. "typsht" is 1 typo away from "typst" (#2407 most popular on PyPI)

</details>

<details><summary><b>pretix/pretix</b>: 6 high or medium</summary>

- **vulnerable** (4): `glob==10.5.0`, `minimatch==10.2.4`, `minimatch==9.0.9`, `semver==7.7.3`  
  e.g. version 10.5.0 is named in 2 OSV advisories: GHSA-3g3m-2fjr-6pw4, GHSA-c6wh-w8c3-cv3g
- **deprecated** (2): `@types/moment`, `bleach`  
  e.g. deprecated: This is a stub types definition for Moment (https://github.com/moment/moment). Moment provides its own type definitions, so you don't need @types/mo

</details>

<details><summary><b>certbot/certbot</b>: 4 high or medium</summary>

- **missing** (3): `certbot-ci`, `letstest`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **vulnerable** (1): `soupsieve==2.10`  
  e.g. version 2.10 is named in 3 OSV advisories: GHSA-6655-6qjp-jx7x, GHSA-7g44-g9rc-x53w, GHSA-mmhr-3c5m-f64f

</details>

<details><summary><b>pallets/flask</b>: 11 high or medium</summary>

- **vulnerable** (10): `flask==2.3.2`, `jinja2==3.1.2`, `werkzeug==2.3.3`, `certifi==2026.7.22`, `cryptography==49.0.0`, `filelock==3.32.2`, `urllib3==2.7.0`, `uv==0.12.0`, `virtualenv==21.7.1`, `werkzeug==3.1.8`  
  e.g. version 2.3.2 is named in 2 OSV advisories: GHSA-68rp-wp8r-4726, PYSEC-2026-2151
- **deprecated** (1): `click-plugins==1.1.1`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>encode/httpx</b>: 4 high or medium</summary>

- **vulnerable** (3): `mkdocs-material==9.6.18`, `cryptography==45.0.7`, `pytest==8.4.1`  
  e.g. version 9.6.18 is named in 2 OSV advisories: GHSA-xvg9-69gf-fjrf, PYSEC-2026-3864
- **deprecated** (1): `mkdocs-material==9.6.18`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>pydantic/pydantic</b>: 9 high or medium</summary>

- **vulnerable** (7): `black==24.10.0`, `filelock==3.18.0`, `pygments==2.19.1`, `pytest==8.4.1`, `virtualenv==20.33.0`, `soupsieve==2.9`, `virtualenv==21.14.9`  
  e.g. version 24.10.0 is named in 4 OSV advisories: GHSA-3936-cmfr-pm3m, GHSA-cg8m-r9f2-5wm2, PYSEC-2026-2120 ...
- **missing** (1): `pydantic-docs`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **deprecated** (1): `mkdocs-material`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>langchain-ai/langchain</b>: 5 high or medium</summary>

- **vulnerable** (4): `soupsieve==2.10`, `chromadb==1.5.9`, `orjson==3.13.0`  
  e.g. version 2.10 is named in 3 OSV advisories: GHSA-6655-6qjp-jx7x, GHSA-7g44-g9rc-x53w, GHSA-mmhr-3c5m-f64f
- **missing** (1): `en-core-web-sm`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code

</details>

<details><summary><b>run-llama/llama_index</b>: 654 high or medium</summary>

- **vulnerable** (646): `jupyter-core==5.7.2`, `soupsieve==2.9.2`, `tornado==6.6`, `pylint==2.15.10`, `soupsieve==2.10`, `orjson==3.13.0`, `protobuf==5.27.3`, `datasets==4.1.1`, `fsspec==2025.9.0`, `setuptools==80.10.2`, `protobuf==4.25.9`, `fsspec==2024.6.1` and 13 more  
  e.g. version 5.7.2 is named in 2 OSV advisories: GHSA-33p9-3p43-82vq, PYSEC-2026-1477
- **deprecated** (7): `bleach`, `mkdocs-material`, `imdbpy==2022.7.9`, `IMDbPY==2022.7.9`, `bleach==6.4.0`, `uv-secure`, `google-generativeai`  
  e.g. deprecated: marked as inactive
- **lookalike** (1): `bagel`  
  e.g. "bagel" is 1 typo away from "babel" (#266 most popular on PyPI)

</details>

<details><summary><b>python-poetry/poetry</b>: 30 high or medium</summary>

- **vulnerable** (20): `filelock==4.2.9`, `certifi==2020.6.20`, `idna==2.10`, `pywin32==227`, `requests==2.24.0`, `urllib3==1.25.10`, `certifi==2020.12.5`, `requests==2.25.1`, `urllib3==1.26.3`, `certifi==2022.12.7`, `urllib3==1.26.14`  
  e.g. version 4.2.9 is named in 30 OSV advisories: GHSA-22wc-j8c9-7gxg, GHSA-386w-3w6q-9c53, GHSA-57mc-wxv7-332q ...
- **missing** (10): `project-with-extras`, `project-with-transitive-file-dependencies`, `inner-directory-project`, `invalid_dep`, `invalid_source`, `invalid_source_multi`, `quix`, `project-with-setup`, `bazz`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code

</details>

<details><summary><b>pytorch/pytorch</b>: 7 high or medium</summary>

- **vulnerable** (6): `setuptools==83.0.0`, `pytest==7.3.2`, `lxml==5.3.0`, `setuptools==78.1.1`, `minimatch==11.0.9`, `semver==7.8.5`  
  e.g. version 83.0.0 is named in 1 OSV advisory: GHSA-xmj3-9gf7-h52w
- **dependency-confusion** (1): `--extra-index-url`  
  e.g. pip mixes this index with PyPI; the highest version wins

</details>

<details><summary><b>Textualize/rich</b>: 2 high or medium</summary>

- **vulnerable** (2): `filelock==4.1.0`, `filelock==4.2.9`  
  e.g. version 4.1.0 is named in 44 OSV advisories: GHSA-22wc-j8c9-7gxg, GHSA-2g95-wg33-c5x2, GHSA-386w-3w6q-9c53 ...

</details>

<details><summary><b>Textualize/textual</b>: 17 high or medium</summary>

- **vulnerable** (17): `aiohttp==3.13.1`, `anyio==4.11.0`, `black==24.4.2`, `certifi==2025.10.5`, `filelock==3.19.1`, `gitpython==3.1.45`, `h11==0.14.0`, `idna==3.11`, `mkdocs-material==9.6.22`, `msgpack==1.1.2`, `multidict==6.7.0`, `pygments==2.19.2` and 5 more  
  e.g. version 3.13.1 is named in 98 OSV advisories: GHSA-24c4-3p7v-29cm, GHSA-28qf-cpwq-vmc2, GHSA-2fqr-mr3j-6wp8 ...

</details>

<details><summary><b>pytest-dev/pytest</b>: 6 high or medium</summary>

- **vulnerable** (6): `certifi==2026.1.4`, `idna==3.11`, `pygments==2.19.2`, `requests==2.32.5`, `setuptools==80.9.0`, `urllib3==2.6.3`  
  e.g. version 2026.1.4 is named in 2 OSV advisories: GHSA-6q48-6c7w-9gw2, PYSEC-2026-4320

</details>

<details><summary><b>microsoft/autogen</b>: 93 high or medium</summary>

- **missing** (2): `autogen_test_utils`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **vulnerable** (90): `aiohttp==3.11.11`, `anyio==4.8.0`, `certifi==2024.12.14`, `chromadb==0.6.3`, `filelock==3.17.0`, `fsspec==2025.2.0`, `h11==0.14.0`, `idna==3.10`, `oauthlib==3.2.2`, `opentelemetry-api==1.29.0`, `orjson==3.10.15`, `pillow==11.1.0` and 65 more  
  e.g. version 3.11.11 is named in 100 OSV advisories: GHSA-24c4-3p7v-29cm, GHSA-28qf-cpwq-vmc2, GHSA-2fqr-mr3j-6wp8 ...
- **deprecated** (1): `@types/uuid`  
  e.g. deprecated: This is a stub types definition. uuid provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>crewAIInc/crewAI</b>: 18 high or medium</summary>

- **hidden-characters** (6): `{{crewai_dependency}}`, `{{crewai_tools_dependency}}`  
  e.g. name contains U+007B LEFT CURLY BRACKET, U+007D RIGHT CURLY BRACKET; it reads as "crewai_dependency"
- **vulnerable** (11): `bracex==2.6`, `chromadb==1.5.9`, `couchbase==4.6.1`, `filelock==3.29.1`, `mem0ai==2.0.4`, `orjson==3.11.9`, `pillow==12.3.0`, `pymongo==4.18.2`, `soupsieve==2.10`, `unstructured==0.18.32`, `wcmatch==10.1`  
  e.g. version 2.6 is named in 3 OSV advisories: GHSA-88pj-cgpg-492r, GHSA-f5rx-pv38-28f9, GHSA-q3p5-v4g2-85hm
- **deprecated** (1): `composio-core`  
  e.g. deprecated: marked as inactive

</details>

<details><summary><b>browser-use/browser-use</b>: 1 high or medium</summary>

- **vulnerable** (1): `filelock==4.2.9`  
  e.g. version 4.2.9 is named in 30 OSV advisories: GHSA-22wc-j8c9-7gxg, GHSA-386w-3w6q-9c53, GHSA-57mc-wxv7-332q ...

</details>

<details><summary><b>huggingface/transformers</b>: 1 high or medium</summary>

- **vulnerable** (1): `datasets==1.8.0`  
  e.g. version 1.8.0 is named in 2 OSV advisories: GHSA-379c-qx7v-6h59, PYSEC-2026-3716

</details>

<details><summary><b>microsoft/vscode</b>: 16 high or medium</summary>

- **vulnerable** (4): `zod==3.25.76`, `zod==4.4.3`, `semver==7.5.2`  
  e.g. version 3.25.76 is named in 1 OSV advisory: GHSA-mrhx-c7xc-m3w5
- **deprecated** (12): `@types/minimatch`, `@opentelemetry/sdk-trace-node`, `@vscode/webview-ui-toolkit`, `@azure/ms-rest-azure-env`, `@types/cookie`, `@types/windows-foreground-love`, `asar`, `rcedit`, `@types/rimraf`, `@types/glob`  
  e.g. deprecated: This is a stub types definition. minimatch provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>immich-app/immich</b>: 5 high or medium</summary>

- **missing** (1): `immich-model`  
  e.g. not published on PyPI: anyone can register this name and the next install runs their code
- **vulnerable** (3): `orjson==3.13.0`, `setuptools==80.9.0`, `wheel==0.45.1`  
  e.g. version 3.13.0 is named in 4 OSV advisories: PYSEC-2026-4403, PYSEC-2026-4404, PYSEC-2026-4405 ...
- **deprecated** (1): `fluent-ffmpeg`  
  e.g. deprecated: Package no longer supported. Contact Support at https://www.npmjs.com/support for more info.

</details>

<details><summary><b>bitwarden/clients</b>: 72 high or medium</summary>

- **vulnerable** (65): `multer==2.4.0`, `node-forge==1.4.0`, `@angular/common==21.2.17`, `@angular/compiler==21.2.17`, `@angular/core==21.2.17`, `@angular/router==21.2.17`, `@babel/core==7.29.0`, `@babel/core==7.28.6`, `@hono/node-server==2.1.3`, `@modelcontextprotocol/sdk==1.30.0`, `ajv==8.17.1`, `axios==1.18.1` and 45 more  
  e.g. version 2.4.0 is named in 1 OSV advisory: GHSA-q7qp-rjg7-q26m
- **withdrawn** (5): `@koa/router==15.7.0`, `@angular/animations==21.2.17`, `@angular/platform-browser-dynamic==21.2.17`, `eslint==9.39.4`  
  e.g. version 15.7.0 was withdrawn: Security: before 15.7.2, middleware added with router.use() (such as an auth check) can be skipped by a router prefix, a route pat
- **deprecated** (2): `@types/inquirer==8.2.10`, `@types/lowdb==1.0.15`  
  e.g. deprecated: This is a stub types definition. inquirer provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>mattermost/mattermost</b>: 172 high or medium</summary>

- **vulnerable** (156): `fast-xml-parser==5.3.1`, `@babel/runtime==7.24.6`, `@redocly/cli==1.13.0`, `@tootallnate/once==2.0.0`, `ajv==8.11.0`, `brace-expansion==2.0.1`, `brace-expansion==1.1.11`, `dompurify==3.1.4`, `form-data==4.0.0`, `glob==7.2.3`, `handlebars==4.7.8`, `js-yaml==4.1.0` and 111 more  
  e.g. version 5.3.1 is named in 9 OSV advisories: GHSA-37qj-frw5-hhjh, GHSA-474x-hrwr-fgx4, GHSA-7cfw-w2rf-f3jc ...
- **withdrawn** (10): `eslint==9.39.5`, `eslint==9.39.4`, `glob==13.0.6`, `@mui/base==5.0.0-beta.70`, `bootstrap==3.4.1`, `@testing-library/jest-dom==6.10.0`, `@types/react-virtualized-auto-sizer==1.0.8`  
  e.g. version 9.39.5 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.
- **deprecated** (5): `@types/marked==0.7.4`, `@types/react-bootstrap==0.32.37`, `@types/react-window==1.8.8`, `@types/react-window-infinite-loader==1.0.9`, `@types/react-bootstrap`  
  e.g. deprecated: This is a stub types definition. marked provides its own type definitions, so you do not need this installed.
- **lookalike** (1): `eslint-plugin-headers`  
  e.g. "eslint-plugin-headers" is 1 typo away from "eslint-plugin-header" (#4182 most popular on npm)

</details>

<details><summary><b>jitsi/jitsi-meet</b>: 102 high or medium</summary>

- **vulnerable** (86): `@excalidraw/mermaid-to-excalidraw==1.1.2`, `bigint-buffer==1.1.5`, `body-parser==1.20.3`, `cross-spawn==7.0.6`, `css-what==6.1.0`, `decode-uri-component==0.4.1`, `decode-uri-component==0.2.2`, `diff==5.2.0`, `dompurify==3.1.6`, `fast-xml-parser==4.5.6`, `flatted==3.2.5`, `follow-redirects==1.15.6` and 64 more  
  e.g. version 1.1.2 is named in 1 OSV advisory: GHSA-39h7-pwv7-rc3x
- **withdrawn** (9): `abab==2.0.6`, `bc-css-flags==3.0.0`, `text-encoding==0.7.0`, `@babel/plugin-proposal-nullish-coalescing-operator==7.18.6`, `@babel/plugin-proposal-optional-chaining==7.21.0`, `eslint==8.57.0`, `text-encoding==0.0.0`, `react-native==0.0.0`, `glob==12.0.0`  
  e.g. version 2.0.6 was withdrawn: Use your platform's native atob() and btoa() methods instead
- **deprecated** (7): `@types/pixelmatch==5.2.5`, `@types/react-window==1.8.5`, `@types/uuid==8.3.4`, `abab==0.0.0`, `lib-jitsi-meet==0.0.0`, `@babel/plugin-proposal-nullish-coalescing-operator==0.0.0`, `@babel/plugin-proposal-optional-chaining==0.0.0`  
  e.g. deprecated: This is a stub types definition. pixelmatch provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>Kong/insomnia</b>: 113 high or medium</summary>

- **vulnerable** (101): `@babel/core==7.29.0`, `@hono/node-server==1.19.12`, `@humanfs/node==0.16.7`, `@vitest/mocker==3.2.4`, `baseline-browser-mapping==2.10.13`, `body-parser==2.3.0`, `body-parser==1.20.8`, `brace-expansion==1.1.18`, `brace-expansion==2.1.4`, `brace-expansion==1.1.13`, `brace-expansion==1.1.14`, `brace-expansion==5.0.5` and 77 more  
  e.g. version 7.29.0 is named in 1 OSV advisory: GHSA-4x5r-pxfx-6jf8
- **missing** (3): `@kong/insomnia-plugin-external-vault==0.1.6`, `@kong/insomnia-plugin-ai`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **deprecated** (7): `crypto-js`, `@types/uuid`, `httplease-asap`, `@types/content-disposition`, `@types/diff`, `@types/marked`  
  e.g. deprecated: Active development of CryptoJS has been discontinued. This library is no longer maintained.
- **withdrawn** (1): `apiconnect-wsdl==2.0.36`  
  e.g. version 2.0.36 was withdrawn: Package no longer supported. Contact Support at https://www.npmjs.com/support for more info.
- **lookalike** (1): `objectpath`  
  e.g. "objectpath" is 1 typo away from "object-path" (#3462 most popular on npm)

</details>

<details><summary><b>mastodon/mastodon</b>: 3 high or medium</summary>

- **withdrawn** (2): `@github/webauthn-json==2.1.1`, `eslint==9.39.5`  
  e.g. version 2.1.1 was withdrawn: Deprecated: Modern browsers support built-in WebAuthn JSON methods. Please use native browser methods instead. For more information
- **deprecated** (1): `@types/emoji-mart==3.0.14`  
  e.g. deprecated: This is a stub types definition. emoji-mart provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>excalidraw/excalidraw</b>: 14 high or medium</summary>

- **vulnerable** (11): `@excalidraw/excalidraw==0.18.0`, `nanoid==3.3.8`, `vite==5.4.21`, `esbuild==0.19.10`, `vitest==3.0.6`  
  e.g. version 0.18.0 is named in 1 OSV advisory: GHSA-39h7-pwv7-rc3x
- **withdrawn** (2): `@types/socket.io-client==3.0.0`, `eslint==7.32.0`  
  e.g. version 3.0.0 was withdrawn: This is a stub types definition. socket.io-client provides its own type definitions, so you do not need this installed.
- **deprecated** (1): `@types/pako==2.0.3`  
  e.g. deprecated: This is a stub types definition. pako provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>TryGhost/Ghost</b>: 7 high or medium</summary>

- **vulnerable** (2): `postcss==8.2.13`  
  e.g. version 8.2.13 is named in 5 OSV advisories: GHSA-6g55-p6wh-862q, GHSA-7fh5-64p2-3v2j, GHSA-fxqj-rqcc-2cmp ...
- **withdrawn** (5): `eslint==9.39.5`, `recharts==2.15.4`, `path-match==1.2.4`, `gulp-util==3.0.7`, `i18next-parser==9.4.0`  
  e.g. version 9.39.5 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.

</details>

<details><summary><b>strapi/strapi</b>: 67 high or medium</summary>

- **vulnerable** (13): `glob==13.0.7`, `semver==7.7.4`, `@apollo/server==4.13.0`  
  e.g. version 13.0.7 is named in 2 OSV advisories: GHSA-c6wh-w8c3-cv3g, GHSA-qxr8-q827-836c
- **malware** (25): `vitest-config==5.67.0`  
  e.g. OSV reports this package as malicious: MAL-2026-1487
- **missing** (8): `@strapi/admin-test-utils==5.67.0`, `unit-test-utils==5.67.0`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **withdrawn** (7): `eslint==8.57.1`, `glob==13.0.7`, `@koa/router==12.0.2`, `@apollo/server==4.13.0`  
  e.g. version 8.57.1 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.
- **deprecated** (14): `pkg-up==3.1.0`, `@types/eventsource==1.1.15`, `@types/inquirer==9.0.9`, `@types/react-window==1.8.8`, `@types/bcryptjs==2.4.3`, `@types/configstore==5.0.1`, `@types/koa__router==12.0.0`, `read-pkg-up==7.0.1`  
  e.g. deprecated: Renamed to package-up

</details>

<details><summary><b>n8n-io/n8n</b>: 31 high or medium</summary>

- **vulnerable** (12): `minimatch==10.2.5`, `semver==7.7.4`, `pygments==2.19.2`, `pytest==9.0.1`, `ws==8.20.1`, `tmp==0.2.4`, `aiohttp==3.12.15`, `idna==3.10`, `pytest==8.4.1`, `setuptools==80.10.2`  
  e.g. version 10.2.5 is named in 2 OSV advisories: GHSA-c859-jr93-m5j4, GHSA-g3hv-75wg-m249
- **deprecated** (9): `@opentelemetry/sdk-trace-node`, `@types/psl==1.1.3`, `@types/app-root-path`, `@types/mkdirp`, `@types/uuid`, `@types/psl`, `@types/amqplib`, `@types/lossless-json`, `@types/mailparser`  
  e.g. deprecated: Use @opentelemetry/sdk-trace package
- **withdrawn** (10): `eslint==9.32.0`, `@xata.io/client==0.28.4`, `@opentelemetry/sdk-trace-node==2.10.0`, `prom-client==15.1.3`  
  e.g. version 9.32.0 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.

</details>

<details><summary><b>supabase/supabase</b>: 54 high or medium</summary>

- **vulnerable** (29): `fonttools==4.53.1`, `pillow==10.4.0`, `urllib3==2.2.2`, `certifi==2023.7.22`, `filelock==3.12.0`, `fonttools==4.39.4`, `fsspec==2023.5.0`, `idna==3.4`, `jinja2==3.1.2`, `pillow==9.5.0`, `requests==2.31.0`, `scikit-learn==1.2.2` and 14 more  
  e.g. version 4.53.1 is named in 2 OSV advisories: GHSA-768j-98cg-p3fv, PYSEC-2026-1389
- **deprecated** (15): `jsrsasign`, `mdast`, `crypto-js`, `@types/react-grid-layout`, `@types/animejs`, `@types/classnames`, `@types/mdx-js__react`, `@types/parse-numeric-range`, `lucide-vue-next`, `@types/uuid`, `@types/react-native`, `protractor` and 1 more  
  e.g. deprecated: This package is no longer maintained.
- **withdrawn** (10): `react-simple-maps==4.0.0-beta.6`, `wrangler==2.20.1`, `eslint==8.27.0`, `eslint==8.26.0`, `next==14.2.10`, `next==15.3.1`, `eslint==8.25.0`, `eslint==8.34.0`  
  e.g. version 4.0.0-beta.6 was withdrawn: Unreleased v4 prerelease. Please upgrade to react-simple-maps@5.

</details>

<details><summary><b>grafana/grafana</b>: 13 high or medium</summary>

- **withdrawn** (4): `@opentelemetry/exporter-collector==0.25.0`, `eslint==9.32.0`  
  e.g. version 0.25.0 was withdrawn: Please use trace and metric specific exporters @opentelemetry/exporter-trace-otlp-http and @opentelemetry/exporter-metrics-otlp-ht
- **deprecated** (9): `@types/history==4.7.11`, `@types/react-window==1.8.8`, `@types/react-window-infinite-loader`, `@types/slate-react==0.22.9`, `prom-client`, `@types/slate-react`  
  e.g. deprecated: This is a stub types definition. history provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>outline/outline</b>: 3 high or medium</summary>

- **deprecated** (3): `@types/mailparser`, `@types/cookie==0.6.0`, `i18next-parser`  
  e.g. deprecated: This is a stub types definition. mailparser provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>RocketChat/Rocket.Chat</b>: 70 high or medium</summary>

- **vulnerable** (26): `semver==7.6.2`, `mongodb==6.16.0`  
  e.g. version 7.6.2 is named in 1 OSV advisory: GHSA-rfgr-cjwv-66j6
- **deprecated** (43): `@slack/rtm-api`, `jsrsasign`, `ldapjs`, `mem`, `nats`, `prom-client`, `@types/bad-words`, `@types/express-rate-limit`, `@types/mailparser`, `@types/marked`, `@types/mkdirp`, `@types/supports-color` and 3 more  
  e.g. deprecated: Package no longer supported. Contact Support at https://www.npmjs.com/support for more info.
- **withdrawn** (1): `@opentelemetry/sdk-trace-base==2.9.0`  
  e.g. version 2.9.0 was withdrawn: Use @opentelemetry/sdk-trace package

</details>

<details><summary><b>freeCodeCamp/freeCodeCamp</b>: 15 high or medium</summary>

- **vulnerable** (11): `fastify==5.8.5`, `nodemailer==6.10.1`, `i18next==25.10.10`, `uuid==8.3.2`, `glob==13.0.7`, `vitest==3.2.7`, `mongodb==6.22.0`, `nanoid==4.0.2`  
  e.g. version 5.8.5 is named in 7 OSV advisories: GHSA-3m5p-2c4r-xxw2, GHSA-4mh8-r7rc-xpvc, GHSA-667r-xxjv-c9mm ...
- **withdrawn** (4): `supertest==6.3.4`, `uuid==8.3.2`, `eslint==9.39.5`, `glob==13.0.7`  
  e.g. version 6.3.4 was withdrawn: Please upgrade to supertest v7.1.3+, see release notes at https://github.com/forwardemail/supertest/releases/tag/v7.1.3 - maintenan

</details>

<details><summary><b>hoppscotch/hoppscotch</b>: 45 high or medium</summary>

- **vulnerable** (32): `axios==1.19.0`, `vite==7.3.2`, `qs==6.15.3`, `semver==7.8.5`, `zod==3.25.32`, `dompurify==3.4.14`, `js-yaml==4.3.1`, `markdown-it==14.3.0`, `uuid==13.0.0`, `vue-i18n==11.4.8`, `glob==13.0.6`, `vitest==4.1.10`  
  e.g. version 1.19.0 is named in 12 OSV advisories: GHSA-3pq3-5fj3-cg6v, GHSA-44g4-m2mj-wpvx, GHSA-4hqw-qxg8-jxx2 ...
- **withdrawn** (13): `eslint==9.39.2`, `@apollo/server==5.5.2`, `graphql-language-service-interface==2.10.2`, `insomnia-importers==3.6.0`, `subscriptions-transport-ws==0.11.0`, `glob==13.0.6`, `vite-plugin-fonts==0.7.0`  
  e.g. version 9.39.2 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.

</details>

<details><summary><b>vercel/next.js</b>: 167 high or medium</summary>

- **vulnerable** (104): `next==16.4.0-canary.31`, `lodash-es==4.17.21`, `zod==3.25.76`, `lodash==4.17.21`, `lodash==4.17.20`, `next==16.4.2`, `next==13.5.11`, `next==15.5.23`, `postcss==8.4.31`, `payload==1.9.2`, `postcss==8.4.24`, `postcss==8.4.41` and 52 more  
  e.g. version 16.4.0-canary.31 is named in 9 OSV advisories: GHSA-2464-fhr4-w9xw, GHSA-673q-mjm6-r5xr, GHSA-7qx7-33qx-rqx2 ...
- **missing** (3): `@vercel/turbopack-ecmascript-runtime`, `@example/common==1.0.0`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **deprecated** (38): `@types/github-slugger`, `term-size==3.0.2`, `@types/cookie`, `@prismicio/helpers`, `@prismicio/slice-simulator-react`, `@prismicio/types`, `constant-case`, `@types/react-native==0.62.10`, `@types/gsap`, `@types/react-instantsearch`, `@types/unsplash-js`, `request` and 21 more  
  e.g. deprecated: This is a stub types definition. github-slugger provides its own type definitions, so you do not need this installed.
- **withdrawn** (22): `tw-animate-css==1.3.3`, `eslint==8.57.1`, `cosmicjs==4.1.7`, `takeshape-routing==4.86.0`, `next==13.4.2`, `next==14.2.2`, `@vercel/kv==3.0.0`, `eslint==9.37.0`, `faunadb==2.6.1`, `glob==7.1.6`, `tar==7.5.7`, `next==15.4.0` and 7 more  
  e.g. version 1.3.3 was withdrawn: Versions prior to 1.5.0 are no longer maintained. Please update to version 1.5.0+

</details>

<details><summary><b>facebook/react</b>: 82 high or medium</summary>

- **vulnerable** (57): `next==15.5.9`, `@babel/core==7.14.3`, `@babel/core==7.12.3`, `@babel/helpers==7.14.0`, `@babel/plugin-transform-modules-systemjs==7.12.1`, `@babel/runtime==7.12.1`, `@babel/runtime==7.12.5`, `ajv==6.12.6`, `ansi-regex==4.1.0`, `ansi-regex==5.0.0`, `bn.js==4.11.9`, `bn.js==5.2.1` and 43 more  
  e.g. version 15.5.9 is named in 35 OSV advisories: GHSA-2464-fhr4-w9xw, GHSA-267c-6grr-h53f, GHSA-26hh-7cqf-hhc6 ...
- **missing** (1): `babel-plugin-react-compiler-rust`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **deprecated** (20): `@tsconfig/node18-strictest`, `@types/glob`, `@babel/plugin-proposal-class-properties`, `@babel/plugin-proposal-private-property-in-object`, `javascript-brunch`, `@babel/plugin-proposal-object-rest-spread`, `coffee-script`, `babel-eslint`, `clipboard-js`, `http2`  
  e.g. deprecated: TypeScript 5.0 supports combining TSConfigs using array syntax in extends
- **withdrawn** (4): `eslint==8.57.0`, `@babel/plugin-proposal-private-property-in-object==7.21.11`, `react-native-web==0.0.0-26873b469`, `puppeteer==1.13.0`  
  e.g. version 8.57.0 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.

</details>

<details><summary><b>expressjs/express</b>: 2 high or medium</summary>

- **vulnerable** (1): `hbs==4.4.0`  
  e.g. version 4.4.0 is named in 1 OSV advisory: GHSA-7f5c-rpf4-86p8
- **withdrawn** (1): `eslint==8.47.0`  
  e.g. version 8.47.0 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.

</details>

<details><summary><b>nestjs/nest</b>: 44 high or medium</summary>

- **vulnerable** (33): `@graphql-tools/utils==12.0.1`, `@tootallnate/once==1.1.2`, `brace-expansion==5.0.9`, `brace-expansion==1.1.13`, `brace-expansion==5.0.5`, `braces==1.8.5`, `braces==2.3.2`, `decode-uri-component==0.2.2`, `diff==2.2.3`, `form-data==2.3.3`, `glob==7.2.3`, `glob==13.0.6` and 21 more  
  e.g. version 12.0.1 is named in 1 OSV advisory: GHSA-c4qx-w738-7hr3
- **withdrawn** (11): `@apollo/server==5.5.4`, `@types/amqplib==2.2.1`, `nats==2.29.3`, `@apollo/federation==0.38.1`  
  e.g. version 5.5.4 was withdrawn: Apollo Server v5 is deprecated and will be end-of-life on June 10, 2027. See https://www.apollographql.com/docs/apollo-server/previ

</details>

<details><summary><b>angular/angular</b>: 28 high or medium</summary>

- **vulnerable** (23): `lite-server==2.6.1`, `@angular/core==0.0.0-PLACEHOLDER`, `@angular/compiler==0.0.0-PLACEHOLDER`, `@angular/common==0.0.0-PLACEHOLDER`  
  e.g. version 2.6.1 is named in 1 OSV advisory: GHSA-89w7-5q45-r53w
- **deprecated** (3): `angular`, `@types/adm-zip`  
  e.g. deprecated: For the actively supported Angular, see https://www.npmjs.com/package/@angular/core. AngularJS support has officially ended. For extended AngularJS 
- **withdrawn** (1): `tslint==6.1.3`  
  e.g. version 6.1.3 was withdrawn: TSLint has been deprecated in favor of ESLint. Please see https://github.com/palantir/tslint/issues/4534 for more information.
- **lookalike** (1): `rollup-plugin-sourcemaps2`  
  e.g. "rollup-plugin-sourcemaps2" is 1 typo away from "rollup-plugin-sourcemaps" (#701 most popular on npm)

</details>

<details><summary><b>vuejs/core</b>: 1 high or medium</summary>

- **deprecated** (1): `esbuild-plugin-polyfill-node`  
  e.g. deprecated: Package no longer supported. Contact Support at https://www.npmjs.com/support for more info.

</details>

<details><summary><b>webpack/webpack</b>: 31 high or medium</summary>

- **missing** (23): `used-lib`, `unused-lib`, `aaa-unused`, `zzz-unused`, `nested-number-range`, `dash-range`, `mixed-range`, `plus-range`, `@scoped/package`, `shared2`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **vulnerable** (6): `css-what==8.0.0`, `css-what==7.0.0`, `glob==13.0.7`, `minimatch==10.2.6`, `semver==7.8.5`  
  e.g. version 8.0.0 is named in 3 OSV advisories: GHSA-2xp8-p559-r942, GHSA-4x64-245j-54h4, GHSA-9j36-46c5-8qff
- **deprecated** (1): `istanbul`  
  e.g. deprecated: This module is no longer maintained, try this instead:
  npm i nyc
Visit https://istanbul.js.org/integrations for other alternatives.
- **withdrawn** (1): `html-minifier-next==9.1.4`  
  e.g. version 9.1.4 was withdrawn: Continued as html-minifier; see https://meiert.com/blog/html-minifier-next-to-html-minifier/

</details>

<details><summary><b>prettier/prettier</b>: 2 high or medium</summary>

- **deprecated** (1): `remark-footnotes==2.0.0`  
  e.g. deprecated: Deprecated: use `remark-gfm`
- **lookalike** (1): `wcwidth.js==2.0.0`  
  e.g. "wcwidth.js" is a variant of "wcwidth" (#3594 most popular on npm)

</details>

<details><summary><b>mermaid-js/mermaid</b>: 29 high or medium</summary>

- **vulnerable** (3): `vite==8.3.4`  
  e.g. version 8.3.4 is named in 1 OSV advisory: GHSA-p4f5-76q4-ffq7
- **missing** (16): `mermaid-fixture-diagram==1.0.0`, `mermaid-fixture-extension==1.0.0`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **withdrawn** (10): `@mermaid-js/diagram-class==13.0.0-alpha.0`, `@mermaid-js/diagram-er==13.0.0-alpha.0`, `@mermaid-js/diagram-journey==13.0.0-alpha.0`, `@mermaid-js/diagram-pie==13.0.0-alpha.0`, `@mermaid-js/diagram-sequence==13.0.0-alpha.0`, `@mermaid-js/diagram-state==13.0.0-alpha.0`, `@mermaid-js/diagram-timeline==13.0.0-alpha.0`, `@mermaid-js/language-server==13.0.0-alpha.0`, `@mermaid-js/layout-elk==13.0.0-alpha.0`, `@mermaid-js/plugin-hand-drawn==13.0.0-alpha.0`  
  e.g. version 13.0.0-alpha.0 was withdrawn: Published by mistake without code. Use 13.0.0-alpha.1 or newer (npm install <pkg>@v13-alpha).

</details>

<details><summary><b>twbs/bootstrap</b>: 7 high or medium</summary>

- **vulnerable** (6): `colord==2.9.3`, `css-what==6.2.2`, `css-what==7.0.0`, `glob==7.2.3`, `katex==0.16.47`, `minimatch==10.2.6`  
  e.g. version 2.9.3 is named in 1 OSV advisory: GHSA-2wm5-q62r-hmrv
- **deprecated** (1): `@types/mime`  
  e.g. deprecated: This is a stub types definition. mime provides its own type definitions, so you do not need this installed.

</details>

<details><summary><b>axios/axios</b>: 14 high or medium</summary>

- **vulnerable** (14): `semver==7.7.4`, `vite==5.4.21`, `semver==6.3.1`, `diff==5.0.0`, `glob==7.2.0`, `js-yaml==4.1.0`, `minimatch==4.2.1`, `nanoid==3.3.1`, `serialize-javascript==6.0.0`, `vite==8.3.5`, `diff==7.0.0`, `glob==10.5.0` and 2 more  
  e.g. version 7.7.4 is named in 1 OSV advisory: GHSA-rfgr-cjwv-66j6

</details>

<details><summary><b>socketio/socket.io</b>: 81 high or medium</summary>

- **vulnerable** (72): `brace-expansion==1.1.11`, `braces==3.0.2`, `diff==5.0.0`, `get-func-name==2.0.0`, `glob==7.2.0`, `js-yaml==4.1.0`, `minimatch==3.0.4`, `nanoid==3.2.0`, `node-fetch==3.2.0`, `picomatch==2.3.1`, `serialize-javascript==6.0.0`, `ws==8.21.0` and 31 more  
  e.g. version 1.1.11 is named in 8 OSV advisories: GHSA-3jxr-9vmj-r5cp, GHSA-6j4f-fj2g-mc7p, GHSA-f886-m6hf-6m8v ...
- **deprecated** (7): `protractor`, `tslint`, `@types/uuid`, `socket.io-redis`  
  e.g. deprecated: We have news to share - Protractor is deprecated and will reach end-of-life by Summer 2023. To learn more and find out about other options please re
- **withdrawn** (2): `next==14.1.4`  
  e.g. version 14.1.4 was withdrawn: This version has a security vulnerability. Please upgrade to a patched version. See https://nextjs.org/blog/security-update-2025-1

</details>

<details><summary><b>prisma/prisma</b>: 9 high or medium</summary>

- **vulnerable** (3): `vite==7.3.1`, `vite==8.0.9`  
  e.g. version 7.3.1 is named in 11 OSV advisories: GHSA-4w7w-66w2-5vf9, GHSA-587h-7wmj-h5pm, GHSA-698v-4r3x-3vcv ...
- **missing** (5): `fixture-registry==1.0.0`, `fixture-third-party==1.0.0`, `fixture-peer`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **withdrawn** (1): `@cloudflare/vitest-pool-workers==0.20.3`  
  e.g. version 0.20.3 was withdrawn: @cloudflare/vitest-pool-workers has been renamed to @cloudflare/vitest-plugin. This package will not receive future updates.

</details>

<details><summary><b>microsoft/TypeScript</b>: 6 high or medium</summary>

- **vulnerable** (4): `cross-spawn==7.0.6`, `minimatch==11.0.9`, `minimatch==10.2.6`, `tar==7.5.23`  
  e.g. version 7.0.6 is named in 3 OSV advisories: GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f
- **missing** (1): `@typescript/typescript==7.1.0`  
  e.g. not published on npm: anyone can register this name and the next install runs their code
- **lookalike** (1): `@typescript/typescript==7.1.0`  
  e.g. "@typescript/typescript" is 1 typo away from "@typescript/typescript6" (#4719 most popular on npm)

</details>

<details><summary><b>puppeteer/puppeteer</b>: 13 high or medium</summary>

- **vulnerable** (12): `glob==7.2.3`, `glob==13.0.7`, `minimatch==10.2.3`, `minimatch==10.2.6`, `semver==7.7.4`, `semver==6.3.1`, `semver==5.7.2`, `css-what==6.1.0`, `serialize-javascript==6.0.2`, `tinypool==1.1.1`, `uuid==8.3.2`, `websocket-driver==0.7.5`  
  e.g. version 7.2.3 is named in 1 OSV advisory: GHSA-c6wh-w8c3-cv3g
- **withdrawn** (1): `eslint==9.39.5`  
  e.g. version 9.39.5 was withdrawn: This version is no longer supported. Please see https://eslint.org/version-support for other options.

</details>

<details><summary><b>chartjs/Chart.js</b>: 3 high or medium</summary>

- **deprecated** (3): `vuepress-plugin-redirect`, `vuepress-plugin-typedoc`, `eslint-plugin-markdown`  
  e.g. deprecated: Please use @vuepress/plugin-redirect@v2 instead

</details>

<details><summary><b>mui/material-ui</b>: 5 high or medium</summary>

- **vulnerable** (3): `next==14.2.35`, `vite==5.4.21`  
  e.g. version 14.2.35 is named in 26 OSV advisories: GHSA-2464-fhr4-w9xw, GHSA-2xp9-vwfh-vxw4, GHSA-36qx-fr4f-26g5 ...
- **deprecated** (2): `@mui/styles`, `@material-ui/core`  
  e.g. deprecated: Deprecated, check the migration instruction in https://mui.com/material-ui/migration/migrating-from-jss/

</details>

<details><summary><b>juice-shop/juice-shop</b>: 71 high or medium</summary>

- **vulnerable** (62): `cross-spawn==7.0.6`, `css-what==8.0.0`, `elliptic==6.6.1`, `fast-uri==3.1.8`, `minimatch==10.2.6`, `postcss-selector-parser==6.1.4`, `semver==7.8.5`, `vite==8.3.0`, `ws==8.21.3`, `ws==8.18.0`, `@cyclonedx/cyclonedx-npm==4.2.1`, `@fastify/busboy==2.1.1` and 44 more  
  e.g. version 7.0.6 is named in 3 OSV advisories: GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f
- **deprecated** (8): `@types/jwt-decode`, `@types/socket.io-client`, `notevil`, `prom-client`, `@types/config`, `@types/diff`, `@types/express-jwt`, `@types/sequelize`  
  e.g. deprecated: This is a stub types definition. jwt-decode provides its own type definitions, so you do not need this installed.
- **withdrawn** (1): `jsonwebtoken==0.4.0`  
  e.g. version 0.4.0 was withdrawn: Critical vulnerability fix in v5.0.0. See https://auth0.com/blog/2015/03/31/critical-vulnerabilities-in-json-web-token-libraries/

</details>

<details><summary><b>adeyosemanputra/pygoat</b>: 77 high or medium</summary>

- **vulnerable** (76): `Flask==2.3.3`, `Werkzeug==2.3.7`, `Jinja2==3.1.2`, `flask==2.0.1`, `pyyaml==5.1`, `pillow==8.0.0`, `werkzeug==2.0.1`, `jinja2==3.0.1`, `gunicorn==20.1.0`, `flask==3.0.2`, `werkzeug==3.0.1`, `Flask==2.0.1` and 28 more  
  e.g. version 2.3.3 is named in 2 OSV advisories: GHSA-68rp-wp8r-4726, PYSEC-2026-2151
- **lookalike** (1): `crispy-bootstrap4==2022.1`  
  e.g. "crispy-bootstrap4" is 1 typo away from "crispy-bootstrap5" (#4281 most popular on PyPI)

</details>

<details><summary><b>appsecco/dvna</b>: 3 high or medium</summary>

- **vulnerable** (2): `mathjs==3.10.1`, `node-serialize==0.0.4`  
  e.g. version 3.10.1 is named in 3 OSV advisories: GHSA-pv8x-p9hq-j328, GHSA-vx5c-87qx-cv6c, GHSA-x2fc-mxcx-w4mf
- **deprecated** (1): `csurf`  
  e.g. deprecated: This package is archived and no longer maintained. For support, visit https://github.com/expressjs/express/discussions

</details>

<details><summary><b>we45/Vulnerable-Flask-App</b>: 14 high or medium</summary>

- **vulnerable** (14): `idna==2.5`, `Jinja2==2.9.6`, `lxml==4.2.1`, `PyJWT==1.5.2`, `certifi==2017.4.17`, `python-docx==0.8.5`, `PyYAML==3.12`, `requests==2.18.1`, `SQLAlchemy==1.1.11`, `tornado==4.5.1`, `urllib3==1.21.1`, `Werkzeug==0.14.1` and 2 more  
  e.g. version 2.5 is named in 4 OSV advisories: GHSA-65pc-fj4g-8rjx, GHSA-jjg7-2v4v-x38h, PYSEC-2024-60 ...

</details>

<details><summary><b>OWASP/NodeGoat</b>: 142 high or medium</summary>

- **vulnerable** (138): `adm-zip==0.4.4`, `ajv==6.10.0`, `ansi-regex==3.0.0`, `async==2.6.1`, `babel-traverse==6.11.4`, `bl==1.0.3`, `bl==1.1.2`, `body-parser==1.18.3`, `brace-expansion==1.1.11`, `brace-expansion==1.1.6`, `braces==2.3.2`, `braces==1.8.5` and 125 more  
  e.g. version 0.4.4 is named in 8 OSV advisories: GHSA-3v6h-hqm4-2rg6, GHSA-7q85-xj36-vmfc, GHSA-8238-w5pm-2374 ...
- **malware** (1): `fsevents==1.2.9`  
  e.g. OSV reports this package as malicious: MAL-2023-462
- **withdrawn** (1): `bcrypt-nodejs==0.0.3`  
  e.g. version 0.0.3 was withdrawn: bcrypt-nodejs is no longer actively maintained. Please use bcrypt or bcryptjs. See https://github.com/kelektiv/node.bcrypt.js/wiki/
- **deprecated** (2): `csurf`, `swig`  
  e.g. deprecated: This package is archived and no longer maintained. For support, visit https://github.com/expressjs/express/discussions

</details>

<details><summary><b>snoopysecurity/dvws-node</b>: 40 high or medium</summary>

- **vulnerable** (38): `@sveltejs/adapter-static==3.0.10`, `@sveltejs/kit==2.70.3`, `cookie==0.6.0`, `devalue==5.9.1`, `dompurify==3.4.14`, `follow-redirects==1.16.0`, `source-map-js==1.2.1`, `vite==8.2.2`, `@graphql-tools/utils==9.2.1`, `@graphql-tools/utils==11.0.0`, `@graphql-tools/utils==8.9.0`, `@protobufjs/utf8==1.1.0` and 25 more  
  e.g. version 3.0.10 is named in 1 OSV advisory: GHSA-jf9x-2fg2-hx4w
- **deprecated** (2): `apollo-server`, `apollo-server-express`  
  e.g. deprecated: The `apollo-server` package is part of Apollo Server v2 and v3, which are now end-of-life (as of October 22nd 2023 and October 22nd 2024, respective

</details>
