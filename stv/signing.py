"""Ed25519 signatures over canonical JSON (docs/bulletin-board.md, "Encoding").

A signature shows who posted something and that nobody changed it since.
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from stv.fiat_shamir import canonical_json

PUBLIC_KEY_HEX_LENGTH = 64  # 32 bytes
SIGNATURE_HEX_LENGTH = 128  # 64 bytes


def new_signing_key():
    """A fresh secret signing key."""
    return Ed25519PrivateKey.generate()


def public_hex(signing_key):
    """The matching public key, as posted in election_setup."""
    return signing_key.public_key().public_bytes_raw().hex()


def sign(signing_key, value):
    """Sign a JSON value. Returns the signature as hex."""
    return signing_key.sign(canonical_json(value)).hex()


def signature_is_valid(public_key_hex, value, signature_hex):
    """Whether signature_hex is this key's signature over this JSON value."""
    # Exact lengths, because bytes.fromhex would also accept extra spaces and newlines.
    if len(public_key_hex) != PUBLIC_KEY_HEX_LENGTH or len(signature_hex) != SIGNATURE_HEX_LENGTH:
        return False
    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        public_key.verify(bytes.fromhex(signature_hex), canonical_json(value))
        return True
    except (InvalidSignature, ValueError):
        return False
