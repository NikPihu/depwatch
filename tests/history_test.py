"""Commit history: run depwatch on every past version of one dependency file, as a CI check on every
commit would have, using what OSV.dev knows today.

Run: python -m tests.history_test OWNER/REPO PATH [WORKDIR]   (needs git and the network)
Example: python -m tests.history_test netbox-community/netbox requirements.txt
Prints one line per commit that changed the file and appends the rows to tests/data/history_results.csv.
Note: an advisory published after a commit was not knowable at that commit; this shows exposure, not blame.
Named *_test.py so the official line counter treats it as a test; unittest does not collect it.
"""
import csv, os, subprocess, sys, tempfile
from collections import Counter

import depwatch

HERE = os.path.dirname(os.path.abspath(__file__))


def main(slug, path, work):
    folder = os.path.join(work, "history", slug.replace("/", "__"))
    git = lambda *a: subprocess.run(["git", "-C", folder, *a], capture_output=True, check=True).stdout
    if not os.path.isdir(os.path.join(folder, ".git")):
        subprocess.run(["git", "clone", "--filter=blob:none", "--no-checkout", "--quiet",
                        f"https://github.com/{slug}.git", folder], check=True)
    log = git("log", "--first-parent", "--format=%H %cs", "--", path).decode().split("\n")
    fetcher = depwatch.Fetcher(os.path.join(work, "cache"))
    rows = []
    for sha, day in reversed([line.split() for line in log if line]):
        try:
            blob = git("show", f"{sha}:{path}")
        except subprocess.CalledProcessError:  # the file was deleted in this commit
            continue
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, os.path.basename(path))
            with open(target, "wb") as f:
                f.write(blob)
            deps, findings, problems, skipped, files = depwatch.scan(target, fetcher)
        checks = Counter(f.check for f in findings)
        advisories = sum(int(f.message.split(" named in ")[1].split()[0]) for f in findings if f.check == "vulnerable")
        row = [slug, path, sha[:10], day, len(deps), sum(bool(d.version) for d in deps),
               sum(f.severity == "high" for f in findings), checks["vulnerable"], advisories]
        rows.append(row)
        print(*row[2:], dict(checks), flush=True)
    out = os.path.join(HERE, "data", "history_results.csv")
    new = not os.path.exists(out)
    with open(out, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if new:
            writer.writerow(["repo", "file", "commit", "date", "packages", "pinned", "high", "vulnerable_packages",
                             "advisories"])
        writer.writerows(rows)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else os.path.join(tempfile.gettempdir(), "depwatch_field"))
