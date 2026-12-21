"""The toy key N = 5 * 7 = 35 is small enough to check every number by hand (N^2 = 1225)."""

import pytest

from stv.paillier import PublicKey

TOY = PublicKey(35)


def test_encryption_matches_hand_computed_values():
    assert TOY.encrypt(2, 3) == 222
    assert TOY.encrypt(3, 4) == 44


def test_multiplying_ciphertexts_adds_plaintexts_and_multiplies_randomness():
    assert TOY.add([222, 44]) == 1193 == TOY.encrypt(2 + 3, 3 * 4)


def test_adding_nothing_gives_zero():
    assert TOY.add([]) == TOY.encrypt_public(0)


def test_public_encryption_uses_no_randomness():
    assert TOY.encrypt_public(5) == 1 + 5 * 35


def test_subtract_undoes_add():
    assert TOY.subtract(1193, 44) == 222


def test_multiply_is_repeated_addition():
    assert TOY.multiply(4, 222) == TOY.add([222] * 4)


def test_re_encryption_only_changes_the_randomness():
    assert TOY.re_encrypt(222, 11) == 1172 == TOY.encrypt(2, 3 * 11)


def test_random_unit_is_always_coprime_to_the_modulus():
    assert all(r % 5 and r % 7 for r in (TOY.random_unit() for _ in range(200)))


@pytest.mark.parametrize("x, r", [(-1, 3), (35, 3), (2, 0), (2, 5), (2, 14)])
def test_bad_plaintext_or_randomness_is_refused(x, r):
    with pytest.raises(ValueError):
        TOY.encrypt(x, r)


@pytest.mark.parametrize("value, expected", [(222, True), (0, False), (1225, False), (-3, False), (10, False)])
def test_is_ciphertext(value, expected):
    assert TOY.is_ciphertext(value) is expected
