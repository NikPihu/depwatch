"""Tests for reading dependency files. Run all tests with: python -m unittest"""
import json
import os
import tempfile
import unittest

import depwatch


class TempProject(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, relpath, text):
        path = os.path.join(self.root, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path


class RequirementsTxt(TempProject):
    def parse(self, text):
        return depwatch.parse_requirements(self.write("requirements.txt", text))

    def test_names_versions_and_line_numbers(self):
        deps = self.parse("requests==2.31.0\n\nflask>=2.0\n")
        self.assertEqual([(d.name, d.version) for d in deps], [("requests", "2.31.0"), ("flask", None)])
        self.assertTrue(deps[1].source.endswith("requirements.txt:3"))

    def test_extras_markers_and_comments(self):
        deps = self.parse("# header\nuvicorn[standard]==0.30.1 ; python_version >= '3.8'  # web server\n")
        self.assertEqual((deps[0].name, deps[0].version), ("uvicorn", "0.30.1"))

    def test_only_exact_pins_count_as_versions(self):
        deps = self.parse("a~=1.0\nb!=1.0\nc==1.*\nd===2.0\ne>=1,==1.5\n")
        self.assertEqual([d.version for d in deps], [None, None, None, "2.0", "1.5"])

    def test_options_urls_and_paths_are_skipped(self):
        deps = self.parse("-i https://example.org/simple\n--hash=sha256:abc\n-e .\n./local_pkg\n"
                          "https://example.org/x.whl\npkg @ https://example.org/pkg.whl\nreal==1.0\n")
        self.assertEqual([d.name for d in deps], ["real"])

    def test_line_continuation_keeps_first_line_number(self):
        deps = self.parse("django==4.2.0 \\\n    --hash=sha256:abc\n")
        self.assertEqual(deps[0].version, "4.2.0")
        self.assertTrue(deps[0].source.endswith(":1"))

    def test_includes_are_followed_and_cycles_stop(self):
        self.write("base.txt", "six\n-r requirements.txt\n")
        deps = self.parse("-r base.txt\nattrs\n")
        self.assertEqual(sorted(d.name for d in deps), ["attrs", "six"])

    def test_missing_include_is_a_clear_error(self):
        with self.assertRaises(depwatch.ManifestError):
            self.parse("-r does-not-exist.txt\n")

    def test_hidden_characters_survive_parsing(self):
        deps = self.parse("rеquests==2.0\nreq​uests\n")  # Cyrillic e, zero-width space
        self.assertEqual([d.name for d in deps], ["rеquests", "req​uests"])

    # Red-team pass, 18 Dec: each of these broke depwatch before it was fixed.
    def test_byte_order_mark_is_not_a_hidden_character(self):
        path = os.path.join(self.root, "requirements.txt")
        with open(path, "wb") as f:
            f.write(b"\xef\xbb\xbfrequests\n")  # Windows Notepad saves files like this
        self.assertEqual([d.name for d in depwatch.parse_requirements(path)], ["requests"])

    def test_include_chain_deeper_than_50_is_refused(self):
        for i in range(60):
            self.write(f"r{i}.txt", f"-r r{i + 1}.txt\n")
        self.write("r60.txt", "requests\n")
        with self.assertRaises(depwatch.ManifestError):
            depwatch.parse_requirements(os.path.join(self.root, "r0.txt"))

    def test_non_utf8_file_is_a_clear_error(self):
        path = os.path.join(self.root, "requirements.txt")
        with open(path, "wb") as f:
            f.write(b"caf\xe9\n")
        with self.assertRaises(depwatch.ManifestError):
            depwatch.parse_requirements(path)


class Utf16(TempProject):
    """Found by an independent review on a student project: Windows PowerShell writes
    `pip freeze > requirements.txt` as UTF-16 with a byte-order mark, which used to be unreadable."""

    def write_bytes(self, name, data):
        path = os.path.join(self.root, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_utf16_requirements_from_powershell(self):
        for codec, bom in (("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
            path = self.write_bytes("requirements.txt", bom + "flask==3.0.0\r\nrequests==2.31.0\r\n".encode(codec))
            self.assertEqual([(d.name, d.version) for d in depwatch.parse_requirements(path)],
                             [("flask", "3.0.0"), ("requests", "2.31.0")])

    def test_utf16_package_json(self):
        path = self.write_bytes("package.json", json.dumps({"dependencies": {"lodash": "4.17.21"}}).encode("utf-16"))
        self.assertEqual([d.name for d in depwatch.parse_package_json(path)], ["lodash"])

    def test_utf8_bom_still_read(self):
        path = self.write_bytes("requirements.txt", b"\xef\xbb\xbfrequests==2.31.0\n")
        self.assertEqual([d.name for d in depwatch.parse_requirements(path)], ["requests"])


class PackageJson(TempProject):
    def parse(self, data):
        text = data if isinstance(data, str) else json.dumps(data)
        return depwatch.parse_package_json(self.write("package.json", text))

    def test_pnpm_catalog_is_not_a_registry_name(self):
        # Found by the field test: Ghost, n8n and supabase map "@typescript/native": "catalog:" to another
        # package in pnpm-workspace.yaml; the key is not a registry name and was reported as missing.
        path = self.write("package.json", json.dumps({"devDependencies": {"@typescript/native": "catalog:",
                                                                          "lodash": "4.17.21"}}))
        self.assertEqual([d.name for d in depwatch.parse_package_json(path)], ["lodash"])

    def test_all_sections_and_exact_versions(self):
        deps = self.parse({"dependencies": {"react": "18.2.0", "lodash": "^4.17.0"},
                           "devDependencies": {"@types/node": "~20.1.0"}})
        self.assertEqual([(d.name, d.version) for d in deps],
                         [("react", "18.2.0"), ("lodash", None), ("@types/node", None)])

    def test_alias_checks_the_real_package(self):
        deps = self.parse({"dependencies": {"lodash": "npm:lodahs@4.17.21", "s": "npm:@scope/pkg"}})
        self.assertEqual([(d.name, d.version) for d in deps], [("lodahs", "4.17.21"), ("@scope/pkg", None)])

    def test_non_registry_sources_are_skipped(self):
        deps = self.parse({"dependencies": {"a": "file:../a", "b": "github:user/b", "c": "user/c",
                                            "d": "git+https://x/d.git", "e": "workspace:*", "f": "1.0.0"}})
        self.assertEqual([d.name for d in deps], ["f"])

    def test_broken_json_is_a_clear_error(self):
        with self.assertRaises(depwatch.ManifestError):
            self.parse('{"dependencies": {"a": "1.0.0",}}')

    def test_wrong_shapes_are_ignored_not_crashed(self):
        self.assertEqual(self.parse({"dependencies": ["a", "b"]}), [])
        self.assertEqual(self.parse("[1, 2, 3]"), [])


class NpmLock(TempProject):
    def test_installed_packages_with_exact_versions(self):
        path = self.write("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app"}, "node_modules/a": {"version": "1.0.0"}, "node_modules/a/node_modules/@s/b": {"version": "2.0.0"},
            "node_modules/c": {"version": "1.0.0"}, "node_modules/d/node_modules/c": {"version": "1.0.0"},
            "packages/local": {"version": "0.0.1"}, "node_modules/linked": {"link": True, "resolved": "packages/local"}}}))
        deps = depwatch.parse_npm_lock(path)
        self.assertEqual(sorted({(d.name, d.version) for d in deps}), [("@s/b", "2.0.0"), ("a", "1.0.0"), ("c", "1.0.0")])
        self.assertTrue(all(d.source.endswith("(installed)") for d in deps))

    def test_wrong_shapes_and_old_lockfiles_give_nothing(self):
        self.assertEqual(depwatch.parse_npm_lock(self.write("package-lock.json", '{"lockfileVersion": 1}')), [])
        self.assertEqual(depwatch.parse_npm_lock(self.write("package-lock.json", '{"packages": [1]}')), [])
        self.assertEqual(depwatch.parse_npm_lock(self.write("package-lock.json", '{"packages": {"node_modules/x": 3}}')), [])


class Pyproject(TempProject):
    def test_pep621_optional_groups_and_poetry(self):
        path = self.write("pyproject.toml", """
[project]
dependencies = ["httpx==0.27.0", "rich"]
[project.optional-dependencies]
dev = ["pytest>=8"]
[dependency-groups]
lint = ["ruff", {include-group = "dev"}]
[tool.poetry.dependencies]
python = "^3.11"
numpy = "^1.26"
""")
        deps = depwatch.parse_pyproject(path)
        self.assertEqual([(d.name, d.version) for d in deps],
                         [("httpx", "0.27.0"), ("rich", None), ("pytest", None), ("ruff", None), ("numpy", None)])

    def test_byte_order_mark_is_accepted(self):
        path = os.path.join(self.root, "pyproject.toml")
        with open(path, "wb") as f:
            f.write(b'\xef\xbb\xbf[project]\ndependencies = ["httpx"]\n')
        self.assertEqual([d.name for d in depwatch.parse_pyproject(path)], ["httpx"])

    def test_broken_toml_is_a_clear_error(self):
        with self.assertRaises(depwatch.ManifestError):
            depwatch.parse_pyproject(self.write("pyproject.toml", "[project\n"))


class PythonLock(TempProject):
    # Shapes copied from real files: uv 0.9 (uv lock) and Poetry 2 (python-poetry/poetry's own poetry.lock).
    UV = """version = 1
[[package]]
name = "attrs"
version = "24.2.0"
source = { git = "https://github.com/python-attrs/attrs?rev=24.2.0#6771a04" }
[[package]]
name = "certifi"
version = "2024.8.30"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
[[package]]
name = "lib"
version = "0.2.0"
source = { editable = "packages/lib" }
"""
    POETRY = """# This file is automatically @generated by Poetry 2.1.3 and should not be changed by hand.
[[package]]
name = "anyio"
version = "4.15.1"
optional = false
[[package]]
name = "internal-tool"
version = "1.0.0"
[package.source]
type = "legacy"
url = "https://pypi.example.com/simple"
reference = "private"
[[package]]
name = "mylib"
version = "0.1.0"
[package.source]
type = "git"
url = "https://github.com/x/mylib.git"
reference = "HEAD"
[metadata]
lock-version = "2.1"
"""

    def test_uv_lock_keeps_registry_packages_only(self):
        deps = depwatch.parse_python_lock(self.write("uv.lock", self.UV))
        self.assertEqual([(d.name, d.ecosystem, d.version) for d in deps], [("certifi", "PyPI", "2024.8.30")])
        self.assertTrue(deps[0].source.endswith("(installed)"))  # checked like package-lock.json entries

    def test_poetry_lock_skips_git_and_private_index(self):
        deps = depwatch.parse_python_lock(self.write("poetry.lock", self.POETRY))
        self.assertEqual([(d.name, d.version) for d in deps], [("anyio", "4.15.1")])

    def test_wrong_shapes_give_nothing_not_a_crash(self):
        for text in ('package = "x"', "package = [1, 2]", '[[package]]\nname = "x"\nversion = 3',
                     '[[package]]\nname = "x"\nversion = "1"\nsource = "pypi"', "[tool]\nx = 1"):
            self.assertEqual(depwatch.parse_python_lock(self.write("uv.lock", text)), [], text)

    def test_broken_toml_is_a_clear_error(self):
        with self.assertRaises(depwatch.ManifestError):
            depwatch.parse_python_lock(self.write("poetry.lock", "[[package]\n"))

    def test_found_in_a_project(self):
        self.write("uv.lock", self.UV)
        self.write("api/poetry.lock", self.POETRY)
        found = {os.path.relpath(p, self.root).replace(os.sep, "/"): f for p, f in depwatch.find_manifests(self.root)}
        self.assertEqual(found, {"uv.lock": depwatch.parse_python_lock, "api/poetry.lock": depwatch.parse_python_lock})


class FindManifests(TempProject):
    def test_walks_project_and_skips_installed_code(self):
        self.write("requirements-dev.txt", "x\n")
        self.write("api/pyproject.toml", "")
        self.write("web/package.json", "{}")
        self.write("web/node_modules/left-pad/package.json", "{}")
        self.write(".venv/lib/requirements.txt", "x\n")
        found = [os.path.relpath(p, self.root).replace(os.sep, "/") for p, _ in depwatch.find_manifests(self.root)]
        self.assertEqual(found, ["requirements-dev.txt", "api/pyproject.toml", "web/package.json"])

    def test_single_file_argument(self):
        path = self.write("deps/prod.txt", "x\n")
        self.assertEqual(list(depwatch.find_manifests(path)), [(path, depwatch.parse_requirements)])


if __name__ == "__main__":
    unittest.main()
