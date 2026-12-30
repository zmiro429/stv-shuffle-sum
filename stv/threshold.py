"""Threshold decryption with proofs (docs/crypto.md, section 4).

Each trustee posts a decryption share and proves it is honest. Anyone can check the shares and
combine any `threshold` of them into the plaintext. The secret key is never rebuilt.
"""

import secrets
from dataclasses import dataclass
from fractions import Fraction

from stv.fiat_shamir import big_to_hex, challenge, hex_to_big

MASK_EXTRA_BITS = 512  # how much longer the proof's random r is than N^2


@dataclass(frozen=True)
class DecryptionShare:
    """What one trustee posts for one ciphertext."""

    trustee: int  # i
    value: int  # c_i = c^(2 * delta * s_i)
    a: int  # proof commitment (c^4)^r
    b: int  # proof commitment v^r
    z: int  # proof answer r + e * delta * s_i


def make_share(key, key_share, ciphertext, election_id, step):
    """Section 4, step 1: compute this trustee's share and prove it is correct."""
    if not key.public_key.is_ciphertext(ciphertext):
        raise ValueError("not a valid ciphertext")
    n2 = key.public_key.modulus_squared
    exponent = key.delta * key_share.secret
    value = pow(ciphertext, 2 * exponent, n2)

    # Prove log_(c^4)(c_i^2) = log_v(v_i): the share uses the same secret as the public v_i.
    r = secrets.randbits(n2.bit_length() + MASK_EXTRA_BITS)
    a = pow(ciphertext, 4 * r, n2)
    b = pow(key.verification_base, r, n2)
    e = _challenge(key, ciphertext, key_share.trustee, value, a, b, election_id, step)
    # z is not reduced, because nobody knows the group order. r is long enough to hide e * exponent.
    z = r + e * exponent
    return DecryptionShare(key_share.trustee, value, a, b, z)


def verify_share(key, ciphertext, share, election_id, step):
    """Anyone can check a posted share. Returns False for anything malformed or dishonest."""
    public_key = key.public_key
    n2 = public_key.modulus_squared
    if not 1 <= share.trustee <= key.trustees:
        return False
    if not all(public_key.is_ciphertext(x) for x in (ciphertext, share.value, share.a, share.b)):
        return False
    # An honest z is at most one bit longer than r. The limit stops huge, slow-to-check answers.
    if not 0 <= share.z < 2 ** (n2.bit_length() + MASK_EXTRA_BITS + 1):
        return False

    e = _challenge(
        key, ciphertext, share.trustee, share.value, share.a, share.b, election_id, step
    )
    v_i = key.verification_keys[share.trustee - 1]
    share_ok = pow(ciphertext, 4 * share.z, n2) == share.a * pow(share.value, 2 * e, n2) % n2
    key_ok = pow(key.verification_base, share.z, n2) == share.b * pow(v_i, e, n2) % n2
    return share_ok and key_ok


def decrypt(key, ciphertext, shares, election_id, step):
    """Combine posted shares into the plaintext, ignoring dishonest and repeated ones."""
    valid = {}
    for share in shares:
        if len(valid) == key.threshold:
            break
        if share.trustee not in valid and verify_share(key, ciphertext, share, election_id, step):
            valid[share.trustee] = share.value
    if len(valid) < key.threshold:
        raise ValueError(f"only {len(valid)} valid shares, but {key.threshold} are needed")
    return combine(key, valid)


def combine(key, values):
    """Section 4, steps 2 and 3. values maps each trustee i to its share c_i, checked before."""
    n = key.public_key.modulus
    n2 = key.public_key.modulus_squared

    # Step 2: Lagrange interpolation at 0, in the exponent. Gives c' = (1 + N)^(4 * delta^2 * x).
    combined = 1
    for i, value in values.items():
        combined = combined * pow(value, 2 * _lagrange(key.delta, i, values), n2) % n2

    # Step 3: (1 + N)^y = 1 + y*N mod N^2, so y can be read off directly.
    if combined % n != 1:
        raise ValueError("the shares don't combine to a plaintext")
    scaled_plaintext = (combined - 1) // n
    return scaled_plaintext * pow(4 * key.delta**2, -1, n) % n


def share_to_data(share):
    """The JSON form of a share, for the bulletin board. The board entry already names the trustee."""
    proof = {"a": big_to_hex(share.a), "b": big_to_hex(share.b), "z": big_to_hex(share.z)}
    return {"share": big_to_hex(share.value), "proof": proof}


def share_from_data(trustee, data):
    """Read a share that the board has already checked against the schema."""
    proof = data["proof"]
    return DecryptionShare(
        trustee, hex_to_big(data["share"]), *(hex_to_big(proof[name]) for name in ("a", "b", "z"))
    )


def _lagrange(delta, i, trustees):
    """lambda_i = delta * product of j / (j - i) over the other trustees j. Always an integer."""
    result = Fraction(delta)
    for j in trustees:
        if j != i:
            result *= Fraction(j, j - i)
    return int(result)


def _challenge(key, ciphertext, trustee, value, a, b, election_id, step):
    """Every public input goes into the hash, so a proof can't be reused anywhere else."""
    statement = {
        "modulus": big_to_hex(key.public_key.modulus),
        "threshold": key.threshold,
        "trustees": key.trustees,
        "verification_base": big_to_hex(key.verification_base),
        "verification_key": big_to_hex(key.verification_keys[trustee - 1]),
        "trustee": trustee,
        "ciphertext": big_to_hex(ciphertext),
        "share": big_to_hex(value),
    }
    commitments = {"a": big_to_hex(a), "b": big_to_hex(b)}
    return challenge(election_id, "tally_decryption", step, statement, commitments)
