"""Red-team pass: hostile inputs against the depwatch command line, one line per attack.

    python -m tests.redteam_test

Each attack runs the real CLI (offline) in a temporary folder and fails on a crash, a hang (over 60 s)
or a wrong outcome. The first run on 18 Dec broke 5 of 18; every one of those is now also a unit test.
Named *_test so the official line counter skips it on every OS.
"""
import json
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "depwatch.py")


def run(root, *args, env=None):
    e = dict(os.environ, **(env or {}))
    r = subprocess.run([sys.executable, TOOL, root, "--offline", *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=e, timeout=60)
    crash = "Traceback" in r.stderr
    return r.returncode, crash, (r.stdout + r.stderr)


def attack(label, files, check=None, args=(), env=None):
    with tempfile.TemporaryDirectory() as tmp:
        for rel, content in files.items():
            path = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(content if isinstance(content, bytes) else content.encode("utf-8"))
        try:
            code, crash, out = run(tmp, *args, env=env)
        except subprocess.TimeoutExpired:
            print(f"FAIL {label:<44} HANG (over 60 s)")
            return
        problem = "CRASH" if crash else (check(code, out) if check else None)
        last = out.strip().splitlines()[-1][:150] if out.strip() else ""
        print(f"{'FAIL' if problem else 'ok  '} {label:<44} exit={code} {problem or ''} | {last}")


cache = tempfile.mkdtemp()
env = {"DEPWATCH_CACHE": cache}

# 1. a -r chain deeper than Python's recursion limit
chain = {f"requirements-{i}.txt": f"-r requirements-{i + 1}.txt\n" for i in range(1500)}
chain["requirements-1500.txt"] = "requests\n"
attack("-r chain 1,500 files deep", chain, env=env)
# 2. UTF-8 byte order marks (Windows Notepad writes them)
attack("BOM in requirements.txt", {"requirements.txt": b"\xef\xbb\xbfrequests\n"},
       lambda c, o: "hidden" in o and "falsely flagged as hidden" or None, env=env)
attack("BOM in package.json", {"package.json": b'\xef\xbb\xbf{"dependencies": {"react": "18.2.0"}}'},
       lambda c, o: "could not read" in o and "rejected a valid file" or None, env=env)
attack("BOM in pyproject.toml", {"pyproject.toml": b'\xef\xbb\xbf[project]\ndependencies = ["httpx"]\n'},
       lambda c, o: "could not read" in o and "rejected a valid file" or None, env=env)
# 3. line endings and whitespace
attack("CRLF + tabs + no final newline", {"requirements.txt": "requests==2.0\r\n\tflask >= 2\r\nattrs"}, env=env)
attack("UTF-16 requirements.txt", {"requirements.txt": "requests\n".encode("utf-16")}, env=env)
# 4. odd names in package.json
attack("empty package name", {"package.json": json.dumps({"dependencies": {"": "1.0.0", "q": "1.0.0"}})}, env=env)
attack("names with ../, ?, #, spaces", {"package.json": json.dumps({"dependencies": {
    "../../etc/passwd": "1.0.0", "a?b#c": "1.0.0", "has space": "1.0.0"}})}, env=env)
attack("non-string versions", {"package.json": json.dumps({"dependencies": {"a": 1, "b": None, "c": [1], "d": {}}})},
       env=env)
attack("deeply nested JSON", {"package.json": "[" * 100000 + "]" * 100000}, env=env)
attack("10 MB single line", {"requirements.txt": "a" * 10_000_000 + "\n"}, env=env)
attack("binary junk as requirements.txt", {"requirements.txt": bytes(range(256)) * 100}, env=env)
# 5. caches and environment
os.makedirs(cache, exist_ok=True)
for name in os.listdir(cache):
    os.remove(os.path.join(cache, name))
attack("warm run (fills cache)", {"requirements.txt": "requests==2.31.0\n"}, env=env, args=())
for name in os.listdir(cache):
    with open(os.path.join(cache, name), "w") as f:
        f.write("{not json")
attack("corrupted cache files", {"requirements.txt": "requests==2.31.0\n"}, env=env)
attack("DEPWATCH_CACHE is a file", {"requirements.txt": "requests\n"}, env={"DEPWATCH_CACHE": TOOL})
# 6. folders
attack("empty folder", {}, lambda c, o: c != 2 and "should be a usage error" or None, env=env)
attack("folder named requirements.txt", {"requirements.txt/x": "y"}, env=env)
attack("only node_modules", {"node_modules/a/package.json": '{"dependencies":{"x":"1.0.0"}}'},
       lambda c, o: c != 2 and "installed code should be skipped" or None, env=env)
