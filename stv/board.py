"""The public bulletin board: an append-only list of signed, hash-chained entries.

See docs/bulletin-board.md. The board checks that every entry has the right format, a valid
signature by the right author, and the hash of the entry before it. It does not check what the
entries mean (ballots, proofs, tallies). That is the job of whoever uses them, and of the verifier.
"""

import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

from stv.fiat_shamir import canonical_json
from stv.signing import sign, signature_is_valid

GENESIS_HASH = "0" * 64  # prev_hash of the first entry
# These appear at most once per election, so nobody can replace the key or the result later.
SINGLE_ENTRY_TYPES = {
    "election_setup", "key_setup", "station_totals", "eligibility_ruling", "final_result",
}
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "board-entry.schema.json"
VALIDATOR = Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


class BoardError(ValueError):
    """The entry, or the board file, breaks the board's rules."""


class Board:
    """A bulletin board, kept in memory and, if a path is given, in a file with one entry per line.

    authority_pk is the election authority's public key. Everyone must know it before the election:
    it is the one key that can't come from the board itself.
    """

    def __init__(self, authority_pk, path=None):
        self.entries = []  # read these freely, but only change them through append()
        self.head = GENESIS_HASH  # hash of the newest entry
        self._public_keys = {"authority": authority_pk}
        self._path = None
        if path is not None:
            self._load(Path(path))

    def post(self, entry_type, author, body, signing_key):
        """Sign a new entry and append it. Returns the entry."""
        entry = {
            "seq": len(self.entries),
            "prev_hash": self.head,
            "type": entry_type,
            "author": author,
            "body": body,
        }
        entry["signature"] = sign(signing_key, entry)
        return self.append(entry)

    def append(self, entry):
        """Check a signed entry and add it at the end. Raises BoardError if it breaks a rule."""
        try:
            line = canonical_json(entry)
        except (TypeError, ValueError) as error:
            raise BoardError(f"not canonical JSON: {error}") from error
        entry = json.loads(line)  # our own copy, so the caller can't change it afterwards
        self._check(entry, line)

        # shortcut: one process writes the file at a time, add a file lock if that changes
        if self._path is not None:
            with self._path.open("ab") as file:
                file.write(line + b"\n")
        self.entries.append(entry)
        self.head = hashlib.sha256(line).hexdigest()
        if entry["type"] == "election_setup":
            self._read_public_keys(entry["body"])
        return entry

    def _load(self, path):
        """Read a board file, checking every entry again. Never trust the file."""
        data = path.read_bytes() if path.exists() else b""
        *lines, rest = data.split(b"\n")
        if rest:
            raise BoardError("the last entry in the file is incomplete")
        for number, line in enumerate(lines):
            try:
                entry = json.loads(line)
                is_canonical = canonical_json(entry) == line
            except (TypeError, ValueError) as error:
                raise BoardError(f"entry {number} is not canonical JSON") from error
            if not is_canonical:
                raise BoardError(f"entry {number} is not canonical JSON")
            self.append(entry)
        self._path = path  # set last, so loading doesn't write the entries again

    def _check(self, entry, line):
        problem = best_match(VALIDATOR.iter_errors(entry))
        if problem:
            raise BoardError(f"wrong format: {problem.json_path}: {problem.message}")
        # Python's regular expressions let a value end in a newline, which the schema forbids.
        if b"\\n" in line:
            raise BoardError("strings must not contain newlines")

        if entry["seq"] != len(self.entries):
            raise BoardError(f"seq is {entry['seq']}, but the next entry is {len(self.entries)}")
        if entry["prev_hash"] != self.head:
            raise BoardError("prev_hash is not the hash of the previous entry")

        self._check_order(entry["type"])
        self._check_author(entry)
        if entry["type"] == "election_setup":
            _check_setup(entry["body"])

    def _check_order(self, entry_type):
        if not self.entries and entry_type != "election_setup":
            raise BoardError("the first entry must be election_setup")
        if entry_type in SINGLE_ENTRY_TYPES:
            if any(earlier["type"] == entry_type for earlier in self.entries):
                raise BoardError(f"there is already a {entry_type} entry")

    def _check_author(self, entry):
        author = entry["author"]
        public_key = self._public_keys.get(author)
        if public_key is None:
            raise BoardError(f"{author} is not in election_setup")
        unsigned = {name: value for name, value in entry.items() if name != "signature"}
        if not signature_is_valid(public_key, unsigned, entry["signature"]):
            raise BoardError(f"the signature is not {author}'s")
        if "trustee" in entry["body"] and author != f"trustee-{entry['body']['trustee']}":
            raise BoardError(f"{author} can't post as trustee {entry['body']['trustee']}")

    def _read_public_keys(self, setup):
        self._public_keys["dealer"] = setup["dealer_sign_pk"]
        self._public_keys["station"] = setup["station_sign_pk"]
        for trustee in setup["trustees"]:
            self._public_keys[f"trustee-{trustee['index']}"] = trustee["sign_pk"]


def _check_setup(setup):
    """Rules about election_setup that a JSON Schema can't express."""
    for name in ("candidates", "trustees"):
        indices = [item["index"] for item in setup[name]]
        if indices != list(range(1, len(indices) + 1)):
            raise BoardError(f"the {name} must be numbered 1, 2, 3, ... in order")
    if setup["threshold"] > len(setup["trustees"]):
        raise BoardError("the threshold is higher than the number of trustees")
    booth_ids = [booth["id"] for booth in setup["booths"]]
    if len(set(booth_ids)) != len(booth_ids):
        raise BoardError("two booths have the same id")


def ballot_fingerprint(ballot):
    """The short name of an encrypted ballot, printed on the receipt. ballot is a list of hex."""
    return hashlib.sha256(canonical_json(ballot)).hexdigest()


def make_receipt(board_signing_key, election_id, fingerprint, entry_hash):
    """The board's signed promise to the voter: this ballot is in the entry with this hash."""
    receipt = {"election_id": election_id, "fingerprint": fingerprint, "entry_hash": entry_hash}
    return {**receipt, "signature": sign(board_signing_key, receipt)}


def receipt_is_valid(board_pk, receipt):
    """If this holds but the ballot is not on the board, the voter can prove the board cheated."""
    unsigned = {name: value for name, value in receipt.items() if name != "signature"}
    return signature_is_valid(board_pk, unsigned, receipt["signature"])
