"""The system must work for any number of voters, candidates, seats and trustees."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from stv.dealer import deal, share_is_valid
from stv.fiat_shamir import MAX_JSON_INTEGER, big_to_hex, canonical_json
from stv.threshold import decrypt, make_share
from tools.test_elections import count, random_groups

D = 1000
SCHEMA = json.loads(
    (Path(__file__).parent.parent / "schemas" / "board-entry.schema.json").read_text(encoding="utf-8")
)


def random_election(voters, candidates, seats):
    popularity = [candidates + 5 - i for i in range(candidates)]  # slightly favors early candidates
    return count(candidates, seats, random_groups(1, voters, popularity), D)


@pytest.mark.parametrize("voters, candidates, seats", [
    (0, 3, 1),
    (1, 1, 1),
    (1, 5, 2),
    (10, 2, 5),
    (57, 4, 4),
    (200, 5, 2),
    (300, 30, 1),
    (500, 12, 8),
    (1000, 25, 15),
])
def test_counting_works_at_any_size(voters, candidates, seats):
    result = random_election(voters, candidates, seats)

    assert len(result["elected"]) == min(seats, candidates)
    assert len(set(result["elected"])) == len(result["elected"])
    for round_ in result["rounds"]:
        tallies = {t["candidate"]: t["tally"] for t in round_["tallies"]}
        # Rounding down can lose weight, but no weight is ever created.
        assert sum(tallies.values()) <= voters * round_["scale"]
        assert all(tallies[c] >= round_["quota_scaled"] for c in round_["elected"])
        # The bound from docs/stv-rules.md, "Size limit".
        assert max(tallies.values()) <= voters * D ** (seats - 1)


def test_a_many_seat_result_fits_on_the_bulletin_board():
    """With many seats, tallies outgrow normal JSON numbers, so the board stores them as hex."""
    last = random_election(1000, 25, 15)["rounds"][-1]
    assert last["scale"] > MAX_JSON_INTEGER
    entry = {
        "seq": 0,
        "prev_hash": "0" * 64,
        "type": "round_result",
        "author": "authority",
        "signature": "00",
        "body": {
            "round": last["round"],
            "scale": big_to_hex(last["scale"]),
            "quota_scaled": big_to_hex(last["quota_scaled"]),
            "tallies": [
                {"candidate": t["candidate"], "tally": big_to_hex(t["tally"])} for t in last["tallies"]
            ],
            "elected": last["elected"],
            "eliminated": last["eliminated"],
            "transfers": [{"candidate": t["candidate"], "a": t["a"]} for t in last["transfers"]],
        },
    }
    validator = Draft202012Validator(SCHEMA)
    assert list(validator.iter_errors(entry)) == []
    canonical_json(entry)  # would raise if any number were too big

    entry["body"]["scale"] = last["scale"]
    assert list(validator.iter_errors(entry)) != []


@pytest.mark.parametrize("trustees, threshold", [(1, 1), (3, 2), (5, 5), (7, 4), (12, 7)])
def test_any_number_of_trustees(trustees, threshold):
    key, key_shares = deal(modulus_bits=256, trustees=trustees, threshold=threshold)
    assert all(share_is_valid(key, share) for share in key_shares)
    c = key.public_key.encrypt(42, key.public_key.random_unit())
    posted = [make_share(key, s, c, "test", "tally/1") for s in key_shares[-threshold:]]
    assert decrypt(key, c, posted, "test", "tally/1") == 42
    with pytest.raises(ValueError):
        decrypt(key, c, posted[1:], "test", "tally/1")
