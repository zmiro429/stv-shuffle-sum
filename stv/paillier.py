"""Paillier encryption with a public key (docs/crypto.md, section 2).

Decryption is in threshold.py, because no single person ever holds the secret key.
"""

import secrets
from dataclasses import dataclass
from math import gcd


@dataclass(frozen=True)
class PublicKey:
    modulus: int  # N = p * q. Only the dealer ever knew p and q.

    @property
    def modulus_squared(self):
        """Ciphertexts are integers mod N^2."""
        return self.modulus**2

    def random_unit(self):
        """A fresh random r in 1..N-1 that is coprime to N."""
        while True:
            r = secrets.randbelow(self.modulus)
            if gcd(r, self.modulus) == 1:
                return r

    def encrypt(self, x, r):
        """E(x; r) = (1 + N)^x * r^N mod N^2. Use r = random_unit() and keep it secret."""
        if not 0 <= x < self.modulus:
            raise ValueError("the plaintext must be in 0..N-1")
        if gcd(r, self.modulus) != 1:
            raise ValueError("r must be coprime to N")
        # (1 + N)^x = 1 + x*N mod N^2: every later binomial term contains N^2.
        message_part = 1 + x * self.modulus
        return message_part * self.random_part(r) % self.modulus_squared

    def encrypt_public(self, x):
        """E(x; 1), which hides nothing: anyone can recompute it. The next shuffle hides it."""
        return self.encrypt(x, 1)

    def random_part(self, rho):
        """rho^N mod N^2: the slow part of encrypting. Multiplying by it re-encrypts."""
        return pow(rho, self.modulus, self.modulus_squared)

    def re_encrypt(self, ciphertext, rho):
        """Same plaintext, new look: c * rho^N. Use rho = random_unit() and keep it secret."""
        return ciphertext * self.random_part(rho) % self.modulus_squared

    def add(self, ciphertexts):
        """Encrypts the sum of the plaintexts: multiply the ciphertexts."""
        total = self.encrypt_public(0)
        for ciphertext in ciphertexts:
            total = total * ciphertext % self.modulus_squared
        return total

    def subtract(self, ciphertext, other):
        """Encrypts the difference of the plaintexts: divide the ciphertexts."""
        return ciphertext * pow(other, -1, self.modulus_squared) % self.modulus_squared

    def multiply(self, factor, ciphertext):
        """Encrypts factor * plaintext, for a public integer factor: raise to that power."""
        return pow(ciphertext, factor, self.modulus_squared)

    def is_ciphertext(self, value):
        """Whether value is a possible ciphertext: in range and coprime to N."""
        return 0 < value < self.modulus_squared and gcd(value, self.modulus) == 1
