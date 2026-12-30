"""The voting booth (docs/crypto.md, section 7), and the checks anyone can run on its ballots.

The booth sees the ranking but never learns who the voter is. The desk (desk.py) is the opposite.
"""

from stv.board import ballot_fingerprint
from stv.fiat_shamir import big_to_hex, hex_to_big
from stv.signing import sign, signature_is_valid

CAST, SPOIL = "cast", "spoil"


class BallotError(ValueError):
    """A ballot, or the way someone tried to use it, breaks the rules."""


class Booth:
    """One booth. For each voter: print_ballot(), then exactly one of cast() or spoil()."""

    def __init__(self, setup, public_key, booth_id, signing_key):
        self._setup = setup  # the body of the election_setup entry
        self._public_key = public_key
        self._booth_id = booth_id
        self._signing_key = signing_key
        self._session = None  # the current voter's ballot, ranking and randomness

    def print_ballot(self, ranking):
        """Steps 1 and 2: encrypt the ranking and print it, before asking "cast or challenge?".

        ranking lists candidate numbers, first choice first. The printout is the voter's to keep,
        so a cheating booth is already committed when it learns what the voter chooses.
        """
        if self._session is not None:
            raise BallotError("the last voter hasn't chosen to cast or challenge yet")
        if not _is_complete_ranking(self._setup, ranking):
            raise BallotError("the ranking must have every candidate exactly once")

        randomness = [self._public_key.random_unit() for _ in ranking]
        ballot = _encrypt(self._public_key, ranking, randomness)
        self._session = (ballot, list(ranking), randomness)
        return {"ballot": ballot, "fingerprint": ballot_fingerprint(ballot)}

    def cast(self):
        """Step 3, "cast": sign the ballot for casting, and forget the ranking and randomness."""
        ballot, _, _ = self._end_session()
        return self._signed(ballot, CAST)

    def spoil(self):
        """Step 3, "challenge": reveal the ranking and randomness. This ballot can't be cast."""
        ballot, ranking, randomness = self._end_session()
        opened = {"ranking": ranking, "randomness": [big_to_hex(r) for r in randomness]}
        return {**self._signed(ballot, SPOIL), **opened}

    def _end_session(self):
        if self._session is None:
            raise BallotError("there is no printed ballot to cast or challenge")
        session, self._session = self._session, None
        return session

    def _signed(self, ballot, action):
        message = _signed_message(self._setup, self._booth_id, action, ballot)
        return {
            "ballot": ballot,
            "booth": self._booth_id,
            "booth_signature": sign(self._signing_key, message),
        }


def check_cast_ballot(setup, public_key, item):
    """Raise BallotError unless a registered booth made this ballot and signed it for casting."""
    if len(item["ballot"]) != len(setup["candidates"]):
        raise BallotError("the ballot has the wrong number of ciphertexts")
    for text in item["ballot"]:
        if not public_key.is_ciphertext(_read_number(text)):
            raise BallotError("the ballot has an invalid ciphertext")
    _check_booth_signature(setup, item, CAST)


def check_spoiled_ballot(setup, public_key, item):
    """Raise BallotError unless the booth encrypted exactly the ranking it says it did.

    This is the check that catches a cheating booth. Encrypting the ranking again with the same
    randomness must give the same ballot. The voter also has to check that the ranking is theirs.
    """
    _check_booth_signature(setup, item, SPOIL)
    if not _is_complete_ranking(setup, item["ranking"]):
        raise BallotError("the ranking must have every candidate exactly once")
    randomness = [_read_number(text) for text in item["randomness"]]
    if len(randomness) != len(item["ranking"]):
        raise BallotError("every choice needs its own randomness")
    try:
        expected = _encrypt(public_key, item["ranking"], randomness)
    except ValueError as error:
        raise BallotError(f"invalid randomness: {error}") from error
    if item["ballot"] != expected:
        raise BallotError("the booth encrypted something else than this ranking")


def _encrypt(public_key, ranking, randomness):
    """A preference-order ballot (Table II): the encrypted candidate at each rank."""
    return [big_to_hex(public_key.encrypt(c, r)) for c, r in zip(ranking, randomness)]


def _is_complete_ranking(setup, ranking):
    return sorted(ranking) == list(range(1, len(setup["candidates"]) + 1))


def _signed_message(setup, booth_id, action, ballot):
    """The action keeps a challenged ballot from being cast, now that its randomness is known."""
    return {
        "election_id": setup["election_id"],
        "booth": booth_id,
        "action": action,
        "fingerprint": ballot_fingerprint(ballot),
    }


def _check_booth_signature(setup, item, action):
    public_keys = {booth["id"]: booth["sign_pk"] for booth in setup["booths"]}
    if item["booth"] not in public_keys:
        raise BallotError(f"{item['booth']} is not a booth in this election")
    message = _signed_message(setup, item["booth"], action, item["ballot"])
    if not signature_is_valid(public_keys[item["booth"]], message, item["booth_signature"]):
        raise BallotError(f"the booth did not sign this ballot as {action}")


def _read_number(text):
    try:
        return hex_to_big(text)
    except ValueError as error:
        raise BallotError("a number in the ballot is not written correctly") from error
