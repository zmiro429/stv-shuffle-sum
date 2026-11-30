"""Build the test elections in test-elections/ with their expected results.

The counter below is a plain, unencrypted implementation of docs/stv-rules.md. Its only job is
to produce expected results that the real tally engine and the verifier are checked against.
Elections 01-08 were also worked out by hand, and the script stops if it disagrees with them.

Run from anywhere:  python tools/test_elections.py
Needs Python 3.10+ and jsonschema (pip install jsonschema).
"""

import json
import random
import re
from collections import Counter
from fractions import Fraction
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "test-elections"
SCHEMA_PATH = ROOT / "schemas" / "test-election.schema.json"
D = 1000  # transfer-value denominator
PLAINTEXT_LIMIT = 2**1023  # tallies must stay below N / 2 for a 2048-bit Paillier N (wide margin)
NAMES = ["Alder", "Birch", "Cedar", "Dogwood", "Elm", "Fir"]  # made-up candidates


def count(m, seats, groups, d):
    """Count one election by docs/stv-rules.md. groups = [(ranking, count), ...]."""
    valid, rejected = [], []
    for ranking, n in groups:
        if sorted(ranking) == list(range(1, m + 1)):
            valid.extend([list(ranking)] * n)
        else:
            rejected.append({"ranking": list(ranking), "count": n})

    quota = len(valid) // (seats + 1) + 1
    weights = [1] * len(valid)
    scale = 1
    continuing = set(range(1, m + 1))
    elected, rounds = [], []

    while len(elected) < seats and len(continuing) > seats - len(elected):
        tops = [next(c for c in r if c in continuing) for r in valid]
        tallies = dict.fromkeys(continuing, 0)
        for w, c in zip(weights, tops):
            tallies[c] += w
        quota_scaled = quota * scale
        rnd = {
            "round": len(rounds) + 1,
            "scale": scale,
            "quota_scaled": quota_scaled,
            "tallies": [{"candidate": c, "tally": tallies[c]} for c in sorted(continuing)],
            "elected": [],
            "eliminated": [],
            "transfers": [],
        }
        rounds.append(rnd)

        winners = sorted(c for c in continuing if tallies[c] >= quota_scaled)
        if winners:
            rnd["elected"] = winners
            elected.extend(winners)
            continuing -= set(winners)
            if len(elected) == seats:
                break
            a = {}
            for c in winners:
                a[c] = d * (tallies[c] - quota_scaled) // tallies[c]
                exact = Fraction(tallies[c] - quota_scaled, tallies[c])
                rnd["transfers"].append(
                    {"candidate": c, "a": a[c], "exact": f"{exact.numerator}/{exact.denominator}"}
                )
            weights = [w * a[c] if c in a else w * d for w, c in zip(weights, tops)]
            scale *= d
        else:
            lowest = min(tallies.values())
            loser = min(c for c in continuing if tallies[c] == lowest)
            rnd["eliminated"] = [loser]
            continuing.remove(loser)

    filled = sorted(continuing) if len(elected) < seats else []
    elected.extend(filled)
    return {
        "valid_ballots": len(valid),
        "rejected": rejected,
        "quota": quota,
        "rounds": rounds,
        "filled": filled,
        "elected": elected,
    }


# (file name, description, candidates, seats, ballot groups,
#  hand-checked tallies per round, hand-checked elected list)
HAND_CHECKED = [
    (
        "01-majority-first-round",
        "One seat. Candidate 1 reaches the quota of 3 in round 1, and counting stops.",
        3, 1,
        [([1, 2, 3], 3), ([2, 1, 3], 1), ([3, 2, 1], 1)],
        [{1: 3, 2: 1, 3: 1}],
        [1],
    ),
    (
        "02-elimination-changes-winner",
        "One seat, quota 5. Nobody reaches it, so 3 is eliminated; its ballots go to 2, "
        "who overtakes the first-round leader 1.",
        3, 1,
        [([1, 3, 2], 4), ([2, 1, 3], 3), ([3, 2, 1], 2)],
        [{1: 4, 2: 3, 3: 2}, {1: 4, 2: 5}],
        [2],
    ),
    (
        "03-surplus-rounding",
        "Two seats, quota 4. Candidate 1's surplus transfers at a = 333 (exact value 1/3). "
        "Rounding down leaves 2 at 1998 against 2000 for 3 and 4, and 3 ends at 3998, just "
        "under the scaled quota of 4000, before filling the last seat.",
        4, 2,
        [([1, 2, 3, 4], 6), ([3, 1, 2, 4], 2), ([4, 3, 2, 1], 2)],
        [{1: 6, 2: 0, 3: 2, 4: 2}, {2: 1998, 3: 2000, 4: 2000}, {3: 3998, 4: 2000}],
        [1, 3],
    ),
    (
        "04-tie-breaks",
        "One seat, quota 3. Two ties for the lowest tally, each broken against the smallest "
        "index: 2 is eliminated in round 1, then 1 in round 2.",
        3, 1,
        [([1, 2, 3], 2), ([2, 3, 1], 1), ([3, 2, 1], 1)],
        [{1: 2, 2: 1, 3: 1}, {1: 2, 3: 2}],
        [3],
    ),
    (
        "05-two-elected-same-round",
        "Three seats, quota 4. Candidates 1 and 2 both reach it in round 1 and transfer at "
        "a = 200 each; 4 and then 5 are eliminated, and 3 fills the last seat.",
        5, 3,
        [([1, 3, 2, 4, 5], 5), ([2, 4, 3, 1, 5], 5), ([3, 4, 5, 1, 2], 1), ([5, 4, 3, 2, 1], 2)],
        [{1: 5, 2: 5, 3: 1, 4: 0, 5: 2}, {3: 2000, 4: 1000, 5: 2000}, {3: 3000, 5: 2000}],
        [1, 2, 3],
    ),
    (
        "06-exact-quota-zero-transfer",
        "Two seats, quota 4. Candidate 1 gets exactly the quota, so a = 0 and its ballots "
        "carry no weight to 2.",
        3, 2,
        [([1, 2, 3], 4), ([2, 3, 1], 2), ([3, 2, 1], 3)],
        [{1: 4, 2: 2, 3: 3}, {2: 2000, 3: 3000}],
        [1, 3],
    ),
    (
        "07-no-contest",
        "Two seats and two candidates. No rounds are counted; both fill the seats.",
        2, 2,
        [([1, 2], 2), ([2, 1], 1)],
        [],
        [1, 2],
    ),
    (
        "08-invalid-ballots-rejected",
        "Election 02 plus three invalid ballots: a repeated candidate, a missing candidate and "
        "an unknown candidate. They are rejected, and the result matches 02.",
        3, 1,
        [([1, 3, 2], 4), ([2, 1, 3], 3), ([3, 2, 1], 2), ([1, 1, 2], 1), ([3, 2], 1), ([1, 2, 4], 1)],
        [{1: 4, 2: 3, 3: 2}, {1: 4, 2: 5}],
        [2],
    ),
]


def random_groups(seed, voters, popularity):
    """Random complete rankings, biased by popularity so surpluses happen.

    random.Random is fine here: this is test data, not cryptographic randomness.
    """
    rng = random.Random(seed)
    rankings = Counter()
    for _ in range(voters):
        left = list(range(1, len(popularity) + 1))
        ranking = []
        while left:
            pick = rng.choices(left, weights=[popularity[c - 1] for c in left])[0]
            ranking.append(pick)
            left.remove(pick)
        rankings[tuple(ranking)] += 1
    return [(list(r), n) for r, n in sorted(rankings.items())]


def dump(obj):
    """JSON with short arrays and small objects kept on one line."""
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    text = re.sub(
        r"\[([-0-9,\s]*)\]",
        lambda mt: "[" + ", ".join(x.strip() for x in mt.group(1).split(",") if x.strip()) + "]",
        text,
    )
    text = re.sub(r"\{([^{}]*)\}", lambda mt: "{" + " ".join(mt.group(1).split()) + "}", text)
    return text + "\n"


def main():
    validator = Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
    elections = []

    for name, description, m, seats, groups, hand_rounds, hand_elected in HAND_CHECKED:
        expected = count(m, seats, groups, D)
        got_rounds = [{t["candidate"]: t["tally"] for t in r["tallies"]} for r in expected["rounds"]]
        if got_rounds != hand_rounds or expected["elected"] != hand_elected:
            raise SystemExit(f"{name}: script disagrees with the hand count: {got_rounds}, {expected['elected']}")
        elections.append((name, description, "hand-checked", m, seats, groups, expected))

    # The demo election: about 200 voters, 5 candidates, 2 seats.
    popularity = [40, 25, 15, 12, 8]
    groups = random_groups(seed=2026, voters=200, popularity=popularity)
    elections.append((
        "09-demo-200-voters",
        "The demo election's size: 200 voters, 5 candidates, 2 seats, with random complete "
        "rankings (seed 2026, biased toward lower indices). Expected results come from the "
        "script only; use it to compare the encrypted tally with the reference counter.",
        "generated", len(popularity), 2, groups, count(len(popularity), 2, groups, D),
    ))

    OUT_DIR.mkdir(exist_ok=True)
    for name, description, source, m, seats, groups, expected in elections:
        for rnd in expected["rounds"]:
            for t in rnd["tallies"]:
                assert t["tally"] < PLAINTEXT_LIMIT, f"{name}: tally too large for the plaintext space"
        doc = {
            "name": name,
            "description": description,
            "source": source,
            "candidates": [{"index": i, "name": NAMES[i - 1]} for i in range(1, m + 1)],
            "seats": seats,
            "transfer_denominator": D,
            "ballots": [{"ranking": r, "count": n} for r, n in groups],
            "expected": expected,
        }
        errors = list(validator.iter_errors(doc))
        if errors:
            raise SystemExit(f"{name}: does not match the schema: {errors[0].message}")
        (OUT_DIR / f"{name}.json").write_text(dump(doc), encoding="utf-8", newline="\n")
        print(f"{name}: {len(expected['rounds'])} rounds, elected {expected['elected']}")


if __name__ == "__main__":
    main()
