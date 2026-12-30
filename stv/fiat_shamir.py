"""Fiat-Shamir challenges (docs/crypto.md, section 6).

A proof needs a random challenge that the prover can't predict. Instead of asking a verifier for
one, we hash everything public about the proof. The prover must fix the statement and the
commitments before it can learn the challenge.
"""

import hashlib
import json

CHALLENGE_BITS = 256
MAX_JSON_INTEGER = 2**53 - 1  # larger integers lose precision in some JSON parsers


def big_to_hex(value):
    """Big integers go into JSON as lowercase hex without leading zeros (docs/bulletin-board.md)."""
    if value < 0:
        raise ValueError("big integers must not be negative")
    return format(value, "x")


def hex_to_big(text):
    """Undo big_to_hex. Refuses any other spelling of the same number, such as "0a" or "A"."""
    value = int(text, 16)
    if text != format(value, "x") or value < 0:
        raise ValueError("big integers are written in lowercase hex without leading zeros")
    return value


def canonical_json(value):
    """The one RFC 8785 byte string for this JSON value, so equal data always hashes equally.

    Python's json module already matches RFC 8785 for the values we use: strings, small integers,
    lists and objects with plain ASCII keys. Anything else is refused.
    """
    _check_supported(value)
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def _check_supported(value):
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_JSON_INTEGER:
            raise ValueError("write big integers with big_to_hex")
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_supported(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise TypeError("object keys must be ASCII strings")
            _check_supported(item)
    else:
        raise TypeError(f"{type(value).__name__} is not allowed in canonical JSON")


def challenge(election_id, entry_type, step, statement, commitments):
    """e = SHA-256(everything public), read as a 256-bit integer.

    The statement must hold every public input of the proof. Leaving one out ("weak
    Fiat-Shamir") can let a cheater choose that input after seeing the challenge.
    """
    data = canonical_json({
        "election_id": election_id,
        "type": entry_type,
        "step": step,
        "statement": statement,
        "commitments": commitments,
    })
    return int.from_bytes(hashlib.sha256(data).digest(), "big")
