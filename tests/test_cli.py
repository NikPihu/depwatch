"""End-to-end tests of the command line, with every network call answered by canned data."""
import contextlib
import json
import io
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

import depwatch

OLD, RECENT = "2016-01-01T00:00:00Z", "2026-11-01T00:00:00Z"
PYPI_PACKAGES = {
    "requests": {"2.31.0": [{"upload_time_iso_8601": RECENT, "yanked": False, "yanked_reason": None}]},
    "nose": {"1.3.7": [{"upload_time_iso_8601": OLD, "yanked": False, "yanked_reason": None}]},
    "oldpin": {"1.0": [{"upload_time_iso_8601": RECENT, "yanked": True, "yanked_reason": "broken build"}],
               "1.1": [{"upload_time_iso_8601": RECENT, "yanked": False, "yanked_reason": None}]},
}


def fake_download(url, body=None):
    """Answer like the real services would, for a tiny world of packages."""
    if "top-pypi-packages" in url:
        return {"rows": [{"project": name} for name in ["requests", "django", "colorama", "urllib3"]]}
    if "ecosyste.ms" in url:
        return [{"name": "lodash"}, {"name": "cross-env"}] if url.endswith("page=1") else []
    if "osv.dev" in url:
        vulns = {("jinja2", "2.4.1"): ["GHSA-1"], ("evilpkg", "1.0.0"): ["MAL-2025-1"]}
        return {"results": [{"vulns": [{"id": i} for i in vulns.get((q["package"]["name"], q.get("version")), [])]}
                            for q in body["queries"]]}
    if url.startswith("https://pypi.org/pypi/"):
        name = url.split("/")[4]
        releases = PYPI_PACKAGES.get(name) or ({"2.4.1": [{"upload_time_iso_8601": RECENT, "yanked": False,
                                                           "yanked_reason": None}]} if name == "jinja2" else None)
        return releases and {"releases": releases, "info": {"classifiers": []}}
    if url.startswith("https://registry.npmjs.org/"):
        name = url.rsplit("/", 1)[1]
        if name in ("lodash", "evilpkg"):
            return {"versions": {"1.0.0": {}}, "dist-tags": {"latest": "1.0.0"}, "time": {"1.0.0": RECENT}}
        if name == "request":
            return {"versions": {"2.88.2": {"deprecated": "request has been deprecated"}},
                    "dist-tags": {"latest": "2.88.2"}, "time": {"2.88.2": "2020-02-11T00:00:00Z"}}
        return None
    raise AssertionError(f"unexpected URL {url}")


class Cli(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, "project")
        os.makedirs(self.root)
        patcher = mock.patch.dict(os.environ, {"DEPWATCH_CACHE": os.path.join(self._tmp.name, "cache")})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as f:
            f.write(text)

    def run_cli(self, *args, download=fake_download):
        out = io.StringIO()
        with mock.patch.object(depwatch, "download", side_effect=download), contextlib.redirect_stdout(out):
            code = depwatch.main([self.root, *args])
        return code, out.getvalue()

    def test_clean_project_exits_zero(self):
        self.write("requirements.txt", "requests\n")
        code, out = self.run_cli()
        self.assertEqual(code, 0, out)
        self.assertIn("1 packages in 1 files, 0 findings", out)
        self.assertIn("1 unpinned packages were not checked for vulnerabilities", out)

    def test_every_check_fires_on_a_risky_project(self):
        self.write("requirements.txt", "reqeusts\nrеquests\njinja2==2.4.1\nnose==1.3.7\noldpin==1.0\n")
        self.write("package.json", '{"dependencies": {"crossenv": "^1.0.0", "request": "2.88.2", "evilpkg": "1.0.0"}}')
        code, out = self.run_cli()
        self.assertEqual(code, 1)
        for expected in ['lookalike: "reqeusts" is 1 typo away from "requests"', "missing: not published on PyPI",
                         "hidden-characters: name contains U+0435", "r\\u0435quests", "vulnerable: version 2.4.1",
                         "unmaintained: no release for", "withdrawn: version 1.0 was withdrawn: broken build",
                         '"crossenv" is 1 typo away from "cross-env"', "withdrawn: version 2.88.2 was withdrawn",
                         "malware: OSV reports this package as malicious: MAL-2025-1"]:
            self.assertIn(expected, out)
        self.assertNotIn("rеquests (PyPI)", out)  # the disguised name is only reported once, escaped
        self.assertLess(out.index("HIGH"), out.index("MEDIUM"))
        self.assertLess(out.index("MEDIUM"), out.index("LOW"))

    def test_extra_index_url_is_a_dependency_confusion_risk(self):
        self.write("requirements.txt", "--extra-index-url https://download.pytorch.org/whl/nightly\nrequests\n")
        code, out = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("HIGH    --extra-index-url (pip)", out)
        self.assertIn("dependency-confusion: pip mixes this index with PyPI", out)
        self.assertIn("1 packages in 1 files", out)  # the option is not counted as a package

    def test_single_index_url_is_fine(self):
        self.write("requirements.txt", "--index-url https://pypi.example.org/simple\nrequests\n")
        self.assertEqual(self.run_cli()[0], 0)

    def test_lockfile_packages_get_osv_in_batches_but_no_lookalike_or_registry_calls(self):
        packages = {f"node_modules/pkg{i}": {"version": "1.0.0"} for i in range(1500)}
        packages["node_modules/evilpkg"] = {"version": "1.0.0"}
        packages["node_modules/lodahs"] = {"version": "1.0.0"}  # a lookalike, but chosen by someone else
        self.write("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": packages}))
        calls = []
        def counting(url, body=None):
            calls.append((url, len(body["queries"]) if body else 0))
            return fake_download(url, body)
        code, out = self.run_cli(download=counting)
        self.assertIn("malware: OSV reports this package as malicious: MAL-2025-1", out)
        self.assertNotIn("lookalike", out)
        self.assertEqual([n for url, n in calls if "osv" in url], [1000, 502])
        self.assertFalse([url for url, n in calls if "registry.npmjs.org" in url])

    def test_fail_on_threshold(self):
        self.write("requirements.txt", "nose==1.3.7\n")  # only a low finding
        self.assertEqual(self.run_cli()[0], 0)
        self.assertEqual(self.run_cli("--fail-on", "low")[0], 1)

    def test_ignore_option_trusts_a_name(self):
        self.write("requirements.txt", "reqeusts\n")
        code, out = self.run_cli("--ignore", "Reqeusts")
        self.assertEqual(code, 0, out)

    def test_unreadable_file_is_reported_and_exits_two(self):
        self.write("requirements.txt", "requests\n")
        self.write("package.json", "{broken")
        code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("note: could not read", out)

    def test_deeply_nested_json_is_reported_not_crashed(self):  # red-team pass
        self.write("package.json", "[" * 100000 + "]" * 100000)
        self.write("requirements.txt", "requests\n")
        code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("nested too deeply to read", out)

    def test_network_down_says_what_was_not_checked(self):
        self.write("requirements.txt", "jinja2==2.4.1\n")
        code, out = self.run_cli(download=urllib.error.URLError("offline"))
        self.assertEqual(code, 2)  # incomplete scan: never reported as a clean pass
        for skipped in ["health check for some PyPI", "vulnerability check"]:
            self.assertIn(f"not checked: {skipped}", out)
        self.assertNotIn("lookalike check", out)  # popularity lists ship with depwatch: no network needed

    def test_empty_folder_and_missing_path_are_usage_errors(self):
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(io.StringIO()):
            self.run_cli()
        self.assertEqual(raised.exception.code, 2)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            depwatch.main([os.path.join(self.root, "nope")])


if __name__ == "__main__":
    unittest.main()
