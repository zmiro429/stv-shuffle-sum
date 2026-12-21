import hashlib

import pytest

from stv.fiat_shamir import big_to_hex, canonical_json, challenge

ARGS = {
    "election_id": "test",
    "entry_type": "tally_decryption",
    "step": "tally/1",
    "statement": {"x": "1f"},
    "commitments": {"a": "2"},
}


def test_canonical_json_sorts_keys_and_drops_spaces():
    assert canonical_json({"b": [1, True], "a": "é"}) == '{"a":"é","b":[1,true]}'.encode()


def test_challenge_is_the_hash_of_the_canonical_form():
    text = (
        '{"commitments":{"a":"2"},"election_id":"test","statement":{"x":"1f"},'
        '"step":"tally/1","type":"tally_decryption"}'
    )
    assert challenge(**ARGS) == int(hashlib.sha256(text.encode()).hexdigest(), 16)


@pytest.mark.parametrize("name, other", [
    ("election_id", "test2"),
    ("entry_type", "tally_shuffle"),
    ("step", "tally/2"),
    ("statement", {"x": "20"}),
    ("commitments", {"a": "3"}),
])
def test_every_input_changes_the_challenge(name, other):
    assert challenge(**ARGS) != challenge(**{**ARGS, name: other})


@pytest.mark.parametrize("value", [1.5, 2**53, {"é": 1}, {1: "x"}, b"bytes", [[0.1]]])
def test_values_without_one_clear_encoding_are_refused(value):
    with pytest.raises((TypeError, ValueError)):
        canonical_json(value)


def test_big_to_hex():
    assert [big_to_hex(x) for x in (0, 255, 2**64)] == ["0", "ff", "1" + "0" * 16]
    with pytest.raises(ValueError):
        big_to_hex(-1)
