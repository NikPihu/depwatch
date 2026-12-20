"""Tests for the name checks and the cached fetcher. No test touches the network."""
import http.client
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

import depwatch

PYPI = depwatch.Popular(["requests", "urllib3", "python-dateutil", "django", "six", "beautifulsoup4",
                         "djangorestframework"], "PyPI")
NPM = depwatch.Popular(["react", "lodash", "cross-env", "@babel/cli", "ms"], "npm")


def dep(name, ecosystem="PyPI"):
    return depwatch.Dep(name, ecosystem, None, "test")


def lookalike(name, ecosystem="PyPI"):
    found = depwatch.check_lookalike(dep(name, ecosystem), PYPI if ecosystem == "PyPI" else NPM)
    return found[0].message if found else None


class Typos(unittest.TestCase):
    def test_typo_kinds_each_count_as_one(self):
        for typo in ["reqeusts", "requets", "requestss", "requesta"]:  # swap, missing, extra, wrong
            self.assertTrue(depwatch.one_typo(typo, "requests"), typo)

    def test_two_typos_and_more_are_not_one(self):
        for a, b in [("reqeustz", "requests"), ("abcdef", "uvwxyz"), ("a", "abcdef"), ("xab", "abx"),
                     ("requests", "requests"), ("", "")]:
            self.assertFalse(depwatch.one_typo(a, b), (a, b))  # a shift (xab/abx) is two edits, not a swap

    def test_deletions(self):
        self.assertEqual(depwatch.deletions("abc"), {"abc", "bc", "ac", "ab"})


class Lookalike(unittest.TestCase):
    def test_real_typosquats_are_caught(self):
        self.assertIn('1 typo away from "requests"', lookalike("reqeusts"))
        self.assertIn('"django"', lookalike("djnago"))
        self.assertIn('"beautifulsoup4"', lookalike("beautifulsoup"))
        self.assertIn('"cross-env"', lookalike("crossenv", "npm"))     # npm, 2017
        self.assertIn('"@babel/cli"', lookalike("babelcli", "npm"))    # npm, 2017

    def test_separator_and_affix_variants(self):
        self.assertIn("a variant of", lookalike("python-requests"))
        self.assertIn("a variant of", lookalike("requests-py"))
        self.assertIn('"djangorestframework"', lookalike("django-rest-framework"))

    def test_popular_names_and_case_variants_pass(self):
        for name in ["requests", "Requests", "python_dateutil", "Django"]:
            self.assertIsNone(lookalike(name), name)

    def test_unrelated_and_very_short_names_pass(self):
        self.assertIsNone(lookalike("my-internal-lib"))
        self.assertIsNone(lookalike("sax"))      # one letter from "six", but 3-letter names are too dense
        self.assertIsNone(lookalike("mx", "npm"))

    def test_most_popular_target_wins(self):
        self.assertIn('"requests"', lookalike("requestz"))

    def test_keyboard_neighbours_and_vowels_count_far_letters_do_not(self):
        self.assertTrue(depwatch.near("s", "d") and depwatch.near("e", "r") and depwatch.near("o", "u"))
        self.assertFalse(depwatch.near("q", "m") or depwatch.near("a", "p"))
        self.assertIn('"requests"', lookalike("requeats"))  # s -> a: neighbouring keys
        self.assertIsNone(lookalike("requemts"))           # s -> m: far apart, a different word more likely
        self.assertIn('"django"', lookalike("djnago"))      # swaps are always slips

    def test_first_letter_must_match(self):
        self.assertIsNone(lookalike("wequests"))

    def test_no_popular_list_means_no_guess(self):
        self.assertEqual(depwatch.check_lookalike(dep("reqeusts"), depwatch.Popular([], "PyPI")), [])


class EstablishedProjects(unittest.TestCase):
    """A lookalike with a long release history is reported as low (TypoSmart idea). Measured on 19 Dec:
    32 of 55 false alarms on real packages lowered, 0 of 183 caught attacks (tests/release_history_test.py)."""
    OLD = {"versions": [str(i) for i in range(12)], "first": "2015-03-01T10:00:00Z", "last": "2025-01-01T00:00:00Z"}

    def finding(self, facts):
        return depwatch.check_lookalike(dep("reqeusts"), PYPI, facts)[0]

    def test_long_history_lowers_severity_and_says_why(self):
        found = self.finding(self.OLD)
        self.assertEqual(found.severity, "low")
        self.assertIn("12 releases since 2015", found.message)

    def test_few_releases_or_recent_start_stay_medium(self):
        self.assertEqual(self.finding({**self.OLD, "versions": ["1.0"] * 9}).severity, "medium")
        recent = f"{depwatch.datetime.now().year}-01-01T00:00:00Z"
        self.assertEqual(self.finding({**self.OLD, "first": recent}).severity, "medium")

    def test_no_facts_unknown_date_or_old_cache_stay_medium(self):
        for facts in (None, depwatch.NetworkError, {**self.OLD, "first": None},
                      {"versions": self.OLD["versions"], "last": self.OLD["last"]}):  # cached before "first"
            self.assertEqual(self.finding(facts).severity, "medium", facts)

    def test_registry_answers_give_first_and_last_release(self):
        pypi = depwatch.pypi_facts({"info": {"classifiers": []}, "releases": {
            "1.0": [{"upload_time_iso_8601": "2016-01-02T00:00:00Z", "yanked": False, "yanked_reason": None}],
            "2.0": [{"upload_time_iso_8601": "2020-05-06T00:00:00Z", "yanked": False, "yanked_reason": None}],
            "3.0": []}})
        self.assertEqual((pypi["first"], pypi["last"]), ("2016-01-02T00:00:00Z", "2020-05-06T00:00:00Z"))
        npm = depwatch.npm_facts({"versions": {"1.0.0": {}, "1.1.0": {}}, "dist-tags": {"latest": "1.1.0"},
                                  "time": {"created": "2011-01-01T00:00:00Z", "modified": "2024-01-01T00:00:00Z",
                                           "1.0.0": "2012-01-01T00:00:00Z", "1.1.0": "2013-01-01T00:00:00Z"}})
        self.assertEqual((npm["first"], npm["last"]), ("2012-01-01T00:00:00Z", "2013-01-01T00:00:00Z"))


class HiddenCharacters(unittest.TestCase):
    def check(self, name):
        found = depwatch.check_hidden(dep(name))
        return found[0].message if found else None

    def test_cyrillic_letter_is_named_and_unmasked(self):
        message = self.check("rеquests")
        self.assertIn("U+0435 CYRILLIC SMALL LETTER IE", message)
        self.assertIn('reads as "requests"', message)

    def test_zero_width_space(self):
        self.assertIn("U+200B ZERO WIDTH SPACE", self.check("req​uests"))

    def test_kelvin_sign_is_not_a_k(self):
        # With re.IGNORECASE, [a-z] matches U+212A; this test pins that the pattern does not use it.
        self.assertIn("U+212A KELVIN SIGN", self.check("Keras"))

    def test_fullwidth_letters_fold_to_ascii(self):
        self.assertIn('reads as "six"', self.check("ｓｉｘ"))

    def test_normal_names_pass(self):
        for name in ["requests", "@types/node", "zope.interface", "Flask_Cors-2"]:
            self.assertIsNone(self.check(name), name)


class FetcherCache(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.fetcher = depwatch.Fetcher(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_result_is_shaped_cached_and_reused(self):
        with mock.patch.object(depwatch, "download", return_value={"rows": [1, 2]}) as download:
            self.assertEqual(self.fetcher.get("u", 60, lambda d: d["rows"]), [1, 2])
            self.assertEqual(self.fetcher.get("u", 60, lambda d: d["rows"]), [1, 2])
        self.assertEqual(download.call_count, 1)
        self.assertFalse(self.fetcher.stale)

    def test_missing_package_is_an_answer(self):
        with mock.patch.object(depwatch, "download", return_value=None):
            self.assertIsNone(self.fetcher.get("u", 60))

    def test_network_failure_uses_expired_copy_and_says_so(self):
        with mock.patch.object(depwatch, "download", return_value=[1]):
            self.fetcher.get("u", 60)
        with mock.patch.object(depwatch, "download", side_effect=urllib.error.URLError("down")):
            self.assertEqual(self.fetcher.get("u", -1), [1])  # max_age -1: cache is always expired
        self.assertTrue(self.fetcher.stale)

    def test_cut_off_response_is_a_network_failure(self):
        # Found while building the benchmark: a server closed a 6 MB response early and the
        # resulting http.client.IncompleteRead (not a URLError) crashed the whole run.
        with mock.patch.object(depwatch, "download", side_effect=http.client.IncompleteRead(b"")):
            with self.assertRaises(depwatch.NetworkError):
                self.fetcher.get("u", 60)

    def test_network_failure_without_cache_raises(self):
        with mock.patch.object(depwatch, "download", side_effect=TimeoutError()):
            with self.assertRaises(depwatch.NetworkError):
                self.fetcher.get("u", 60)

    def test_unexpected_response_shape_is_treated_as_a_failure(self):
        with mock.patch.object(depwatch, "download", return_value={"changed": True}):
            with self.assertRaises(depwatch.NetworkError):
                self.fetcher.get("u", 60, lambda d: d["rows"])

    def test_corrupted_cache_is_treated_as_missing(self):  # red-team pass
        with mock.patch.object(depwatch, "download", return_value=[1]):
            self.fetcher.get("u", 60)
        for name in os.listdir(self._tmp.name):
            with open(os.path.join(self._tmp.name, name), "w") as f:
                f.write("{not json")
        with mock.patch.object(depwatch, "download", side_effect=TimeoutError()):
            with self.assertRaises(depwatch.NetworkError):
                self.fetcher.get("u", -1)

    def test_huge_name_is_not_indexed(self):  # red-team pass: a 10 MB name made the check quadratic
        self.assertEqual(depwatch.check_lookalike(dep("r" + "e" * 1_000_000), PYPI), [])

    def test_offline_mode_never_downloads(self):
        offline = depwatch.Fetcher(self._tmp.name, offline=True)
        with mock.patch.object(depwatch, "download") as download:
            with self.assertRaises(depwatch.NetworkError):
                offline.get("u", 60)
        download.assert_not_called()
        self.assertFalse(os.listdir(self._tmp.name))


if __name__ == "__main__":
    unittest.main()


class MalwareReports(unittest.TestCase):
    """Found by an independent review of student projects: every project with an unpinned "axios" was
    flagged as malware because two hijacked axios releases (0.30.4, 1.14.1) have OSV malware reports.
    Without a pinned version only reports of a wholly malicious package may count."""
    VULNS = {"MAL-WHOLE": {"affected": [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
             "MAL-HIJACK": {"affected": [{"versions": ["0.30.4", "1.14.1"]}]}}
    OSV = {("lodahs", None): ["MAL-WHOLE"], ("axios", None): ["MAL-HIJACK", "GHSA-1"],
           ("axios", "1.14.1"): ["MAL-HIJACK"], ("axios", "1.13.5"): [], ("gone", None): ["MAL-GONE"]}

    class Fetcher:
        def get(self, url, max_age, shape=lambda data: data, body=None):
            if body:
                return shape({"results": [{"vulns": [{"id": i} for i in MalwareReports.OSV[
                    q["package"]["name"], q.get("version")]]} for q in body["queries"]]})
            vuln = MalwareReports.VULNS.get(url.rsplit("/", 1)[1])
            return vuln and shape(vuln)  # a 404 is cached as None

    def check(self, name, version=None):
        found = depwatch.check_vulns([depwatch.Dep(name, "npm", version, "package.json")], self.Fetcher())
        return [(f.check, f.message.split(": ")[-1]) for f in found]

    def test_unpinned_fake_package_is_malware(self):
        self.assertEqual(self.check("lodahs"), [("malware", "MAL-WHOLE")])

    def test_unpinned_package_with_hijacked_releases_is_not(self):
        self.assertEqual(self.check("axios"), [])

    def test_pinned_hijacked_release_is_malware(self):
        self.assertEqual(self.check("axios", "1.14.1"), [("malware", "MAL-HIJACK")])
        self.assertEqual(self.check("axios", "1.13.5"), [])

    def test_report_that_cannot_be_fetched_does_not_count(self):
        self.assertEqual(self.check("gone"), [])
