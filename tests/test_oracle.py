"""Oracle tests: the fast lookalike search (SymSpell index + edit distance) must give exactly the same answer
as a slow, obviously correct reference that compares a name with every popular name. Fuzzed over thousands
of random and mutated names on several seeds, so the speed-up can never silently miss a match."""
import os
import random
import string
import unittest

import depwatch


def reference_distance(a, b):
    """Textbook optimal-string-alignment distance: the full table, no shortcuts."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def reference_lookalike(name, ranked_names):
    """The documented rules, checked against every popular name in rank order. No index."""
    sep = depwatch.SEPARATORS.sub
    for target in ranked_names:
        wrong = [(a, b) for a, b in zip(name, target) if a != b] if len(name) == len(target) else []
        slip = len(wrong) != 1 or depwatch.near(*wrong[0])
        typo = len(target) >= 5 and name[:1] == target[:1] and slip and reference_distance(name, target) == 1
        moved = depwatch.UNSCOPE.sub(r"\1-", name) == depwatch.UNSCOPE.sub(r"\1-", target)
        if typo or sep("", name) == sep("", target) and not moved or depwatch.AFFIXES.sub("", name) == target:
            return target
    return None


def mutations(rng, name):
    """A random typo of a real name: wrong, missing, extra or swapped letter, separator games, affixes."""
    i = rng.randrange(len(name))
    letter = rng.choice(string.ascii_lowercase + "-_.")
    return rng.choice([name[:i] + letter + name[i + 1:], name[:i] + name[i + 1:], name[:i] + letter + name[i:],
                       name[:i] + name[i + 1:i + 2] + name[i:i + 1] + name[i + 2:], name.replace("-", ""),
                       name + "-python", "python-" + name, name + "-js", "@" + name.replace("-", "/", 1)])


class OracleAgreement(unittest.TestCase):
    # 400 names per seed keeps `python -m unittest` quick; DEPWATCH_FULL_FUZZ=1 runs 1,500 per seed (~1 min).
    def check(self, ecosystem, seed, count=1500 if os.environ.get("DEPWATCH_FULL_FUZZ") else 400, size=1500):
        with open(os.path.join(depwatch.DATA, f"popular-{ecosystem.lower()}.txt"), encoding="utf-8") as f:
            names = f.read().split()[:size]
        popular = depwatch.Popular(names, ecosystem)
        ranked = sorted(popular, key=popular.get)
        rng = random.Random(seed)
        for _ in range(count):
            base = rng.choice(names)
            name = depwatch.normalize(rng.choice([mutations(rng, base), mutations(rng, mutations(rng, base)),
                                                  "".join(rng.choices(string.ascii_lowercase, k=rng.randint(1, 12)))]),
                                      ecosystem)
            if not name or name in popular:
                continue
            found = depwatch.check_lookalike(depwatch.Dep(name, ecosystem, None, "fuzz"), popular)
            fast = found[0].message.split('"')[3] if found else None
            self.assertEqual(fast, reference_lookalike(name, ranked), f"{ecosystem} seed {seed}: {name!r}")

    def test_pypi_seeds(self):
        for seed in (1, 2, 3):
            self.check("PyPI", seed)

    def test_npm_seeds(self):
        for seed in (4, 5, 6):
            self.check("npm", seed)

    def test_one_typo_matches_reference(self):
        rng = random.Random(9)
        for _ in range(20000):
            a = "".join(rng.choices("abcde", k=rng.randint(0, 7)))
            b = "".join(rng.choices("abcde", k=rng.randint(0, 7)))
            self.assertEqual(depwatch.one_typo(a, b), a != b and reference_distance(a, b) == 1, (a, b))


if __name__ == "__main__":
    unittest.main()
