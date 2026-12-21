"""The trusted dealer: makes the key once and splits it (docs/crypto.md, section 3)."""

import secrets
from dataclasses import dataclass, field
from math import factorial, gcd

from stv.paillier import PublicKey

SMALL_PRIMES = [n for n in range(3, 10_000, 2) if all(n % d for d in range(3, int(n**0.5) + 1, 2))]
PRIME_TEST_ROUNDS = 40  # a composite survives 40 rounds with probability below 2^-80


@dataclass(frozen=True)
class ElectionKey:
    """Everything public about the key. The dealer posts it as key_setup."""

    public_key: PublicKey
    threshold: int  # k: how many trustees it takes to decrypt
    verification_base: int  # v, a random square mod N^2
    verification_keys: tuple  # v_i = v^(delta * s_i), for trustees 1..n in order

    @property
    def trustees(self):
        return len(self.verification_keys)

    @property
    def delta(self):
        """n!, which clears the denominators when shares are combined."""
        return factorial(self.trustees)


@dataclass(frozen=True)
class KeyShare:
    """One trustee's secret. It is left out of repr() so it can't end up in a log."""

    trustee: int  # i, from 1 to n
    secret: int = field(repr=False)  # s_i


def deal(modulus_bits=2048, trustees=5, threshold=3):
    """Make a fresh key. Returns the public ElectionKey and one KeyShare per trustee.

    Use the default 2048 bits for a real election. Tests use small keys because they are fast.
    """
    if not 1 <= threshold <= trustees:
        raise ValueError("the threshold must be between 1 and the number of trustees")

    p = _random_safe_prime(modulus_bits // 2)
    q = p
    while q == p:
        q = _random_safe_prime(modulus_bits // 2)
    modulus = p * q
    public_key = PublicKey(modulus)

    # Step 1: d = 0 mod p'q' removes the randomness from a ciphertext, because r^N raised to p'q'
    # (and squared) is 1. d = 1 mod N keeps the plaintext.
    p_q_prime = ((p - 1) // 2) * ((q - 1) // 2)
    d = p_q_prime * pow(p_q_prime, -1, modulus)

    # Step 2: Shamir sharing. f has degree threshold - 1 and f(0) = d, so any `threshold` points
    # fix f, and fewer points say nothing about d.
    share_modulus = modulus * p_q_prime
    coefficients = [d] + [secrets.randbelow(share_modulus) for _ in range(threshold - 1)]
    shares = [
        KeyShare(i, sum(c * i**power for power, c in enumerate(coefficients)) % share_modulus)
        for i in range(1, trustees + 1)
    ]

    # Step 3: the public values each trustee's proofs are checked against.
    delta = factorial(trustees)
    base = _random_square(public_key)
    verification_keys = tuple(
        pow(base, delta * share.secret, public_key.modulus_squared) for share in shares
    )
    # Step 4: p, q, d and f are never stored or returned, so they are gone when this function
    # ends. Python can't overwrite memory, which is one reason the dealer has to be trusted.
    return ElectionKey(public_key, threshold, base, verification_keys), shares


def share_is_valid(key, share):
    """Each trustee runs this on its own share before the election: v_i = v^(delta * s_i)."""
    if not 1 <= share.trustee <= key.trustees:
        return False
    expected = pow(
        key.verification_base, key.delta * share.secret, key.public_key.modulus_squared
    )
    return expected == key.verification_keys[share.trustee - 1]


def _random_square(public_key):
    while True:
        value = secrets.randbelow(public_key.modulus_squared)
        if gcd(value, public_key.modulus) == 1:
            return pow(value, 2, public_key.modulus_squared)


def _random_safe_prime(bits):
    """A random prime p with p' = (p - 1) / 2 also prime."""
    while True:
        # Setting the top two bits makes p * q exactly 2 * bits long. The low bit makes p' odd.
        half = secrets.randbits(bits - 1) | (0b11 << (bits - 3)) | 1
        p = 2 * half + 1
        # Cheap checks first: they reject about 99% of candidates.
        if any(half % s == 0 or p % s == 0 for s in SMALL_PRIMES):
            continue
        # One round each rejects nearly every remaining composite, then test both thoroughly.
        if _is_probable_prime(half, 1) and _is_probable_prime(p, 1):
            if _is_probable_prime(half, PRIME_TEST_ROUNDS) and _is_probable_prime(p, PRIME_TEST_ROUNDS):
                return p


def _is_probable_prime(n, rounds):
    """Miller-Rabin test for an odd n > 3."""
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False  # definitely composite
    return True
