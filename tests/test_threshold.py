"""Dealer key setup and 3-of-5 decryption, including trustees who cheat or stay away.

The 256-bit test key is far too small to be secure. It only keeps the tests fast.
"""

from dataclasses import replace
from itertools import combinations

import pytest

from stv.dealer import KeyShare, deal, share_is_valid
from stv.threshold import decrypt, make_share, verify_share

CONTEXT = {"election_id": "test", "step": "tally/1"}
PLAINTEXT = 123_456_789


@pytest.fixture(scope="module")
def dealt():
    return deal(modulus_bits=256)


@pytest.fixture(scope="module")
def key(dealt):
    return dealt[0]


@pytest.fixture(scope="module")
def ciphertext(key):
    return key.public_key.encrypt(PLAINTEXT, key.public_key.random_unit())


@pytest.fixture(scope="module")
def shares(dealt, ciphertext):
    key, key_shares = dealt
    return [make_share(key, key_share, ciphertext, **CONTEXT) for key_share in key_shares]


def test_the_modulus_has_the_requested_size(key):
    assert key.public_key.modulus.bit_length() == 256


def test_every_trustee_can_check_its_key_share(dealt):
    key, key_shares = dealt
    assert all(share_is_valid(key, share) for share in key_shares)
    assert not share_is_valid(key, KeyShare(1, key_shares[0].secret + 1))
    assert not share_is_valid(key, KeyShare(2, key_shares[0].secret))
    assert not share_is_valid(key, KeyShare(6, key_shares[0].secret))


def test_a_key_share_never_prints_its_secret(dealt):
    share = dealt[1][0]
    assert str(share.secret) not in repr(share)


def test_any_three_trustees_can_decrypt(key, ciphertext, shares):
    for three in combinations(shares, 3):
        assert decrypt(key, ciphertext, three, **CONTEXT) == PLAINTEXT


def test_two_trustees_are_not_enough(key, ciphertext, shares):
    with pytest.raises(ValueError, match="only 2 valid shares"):
        decrypt(key, ciphertext, shares[:2], **CONTEXT)


def test_a_repeated_share_does_not_count_twice(key, ciphertext, shares):
    with pytest.raises(ValueError, match="only 2 valid shares"):
        decrypt(key, ciphertext, [shares[0], shares[1], shares[1]], **CONTEXT)


@pytest.mark.parametrize("plaintext", [0, 1, 200 * 1000])
def test_other_plaintexts(dealt, plaintext):
    key, key_shares = dealt
    c = key.public_key.encrypt(plaintext, key.public_key.random_unit())
    posted = [make_share(key, s, c, **CONTEXT) for s in key_shares[2:]]
    assert decrypt(key, c, posted, **CONTEXT) == plaintext


def test_an_encrypted_weighted_tally_decrypts_correctly(dealt):
    """Six ballots of weight 333 and two of weight 1000, added without opening any of them."""
    key, key_shares = dealt
    pk = key.public_key
    ones = [pk.encrypt(1, pk.random_unit()) for _ in range(8)]
    tally = pk.add([pk.multiply(333, c) for c in ones[:6]] + [pk.multiply(1000, c) for c in ones[6:]])
    posted = [make_share(key, s, tally, **CONTEXT) for s in key_shares[:3]]
    assert decrypt(key, tally, posted, **CONTEXT) == 6 * 333 + 2 * 1000


def test_honest_shares_verify(key, ciphertext, shares):
    assert all(verify_share(key, ciphertext, share, **CONTEXT) for share in shares)


@pytest.mark.parametrize("part", ["value", "a", "b", "z"])
def test_changing_any_part_of_a_share_is_caught(key, ciphertext, shares, part):
    forged = replace(shares[0], **{part: getattr(shares[0], part) + 1})
    assert not verify_share(key, ciphertext, forged, **CONTEXT)


@pytest.mark.parametrize("change", [
    {"trustee": 2}, {"trustee": 0}, {"trustee": 6}, {"value": 0}, {"a": 0}, {"z": -1}, {"z": 2**5000},
])
def test_malformed_shares_are_rejected_without_crashing(key, ciphertext, shares, change):
    assert not verify_share(key, ciphertext, replace(shares[0], **change), **CONTEXT)


def test_a_share_made_with_the_wrong_secret_is_caught(dealt, ciphertext):
    key, key_shares = dealt
    liar = KeyShare(1, key_shares[0].secret + 1)
    assert not verify_share(key, ciphertext, make_share(key, liar, ciphertext, **CONTEXT), **CONTEXT)


def test_a_proof_cannot_be_reused_elsewhere(key, ciphertext, shares):
    pk = key.public_key
    assert not verify_share(key, ciphertext, shares[0], "another election", CONTEXT["step"])
    assert not verify_share(key, ciphertext, shares[0], CONTEXT["election_id"], "tally/2")
    assert not verify_share(key, pk.re_encrypt(ciphertext, pk.random_unit()), shares[0], **CONTEXT)


def test_two_cheating_trustees_cannot_stop_or_change_the_result(key, ciphertext, shares):
    cheats = [replace(share, value=share.value + 1) for share in shares[:2]]
    assert decrypt(key, ciphertext, cheats + shares[2:], **CONTEXT) == PLAINTEXT


def test_an_invalid_ciphertext_is_refused(dealt):
    key, key_shares = dealt
    with pytest.raises(ValueError):
        make_share(key, key_shares[0], 0, **CONTEXT)


@pytest.mark.parametrize("threshold", [0, 6])
def test_an_impossible_threshold_is_refused(threshold):
    with pytest.raises(ValueError):
        deal(modulus_bits=256, threshold=threshold)
