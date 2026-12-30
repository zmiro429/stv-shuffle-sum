"""The check-in and casting desk (docs/architecture.md, "One vote").

The desk knows who the voter is but never sees the ranking of a ballot that is cast.
"""

from stv.board import ballot_fingerprint
from stv.booth import BallotError, check_cast_ballot, check_spoiled_ballot


class PollBook:
    """Who may vote, and who has checked in. All desks share one, so nobody can vote twice."""

    def __init__(self, registered_voters):
        self._registered = set(registered_voters)
        self._checked_in = set()

    def check_in(self, voter):
        """Mark a voter as checked in. Returns True if their ballot has to be provisional."""
        if voter in self._checked_in:
            raise BallotError(f"{voter} has already checked in")
        self._checked_in.add(voter)
        return voter not in self._registered


class Desk:
    """One polling station's desk. It posts the station's ballots on the board."""

    def __init__(self, board, setup, public_key, poll_book, station, signing_key):
        self._board = board
        self._setup = setup  # the body of the election_setup entry
        self._public_key = public_key
        self._poll_book = poll_book
        self._station = station
        self._signing_key = signing_key
        self._ready = []  # accepted ballots that are not on the board yet
        self._spoiled = []
        self._batches = 0
        self._closed = False
        self.waiting = {}  # voters who checked in but haven't cast yet -> provisional?
        self.check_ins = 0  # goes into station_totals

    def check_in(self, voter):
        """voter is the pseudonym: the number in the poll book. An official has checked the ID."""
        self._must_be_open()
        self.waiting[voter] = self._poll_book.check_in(voter)
        self.check_ins += 1

    def cast(self, voter, scanned):
        """The voter scans a printout that the booth signed as "cast", in front of the committee."""
        self._must_be_open()
        if voter not in self.waiting:
            raise BallotError(f"{voter} hasn't checked in here, or has already voted")
        check_cast_ballot(self._setup, self._public_key, scanned)
        if ballot_fingerprint(scanned["ballot"]) in self._used_fingerprints():
            raise BallotError("this ballot has already been cast")
        # Only copy the fields we know, so nothing extra can reach the public board.
        item = {name: scanned[name] for name in ("ballot", "booth", "booth_signature")}
        self._ready.append({"voter": voter, "provisional": self.waiting.pop(voter), **item})

    def keep_spoiled(self, spoiled):
        """The booth hands over a challenged ballot. It stays private until the poll closes."""
        self._must_be_open()
        check_spoiled_ballot(self._setup, self._public_key, spoiled)
        self._spoiled.append(spoiled)

    def post_batch(self):
        """Post the accepted ballots. Returns the board entry, or None if there are none."""
        if not self._ready:
            return None
        body = {"station": self._station, "batch": self._batches, "ballots": self._ready}
        entry = self._board.post("ballot_batch", "station", body, self._signing_key)
        self._ready = []
        self._batches += 1
        return entry

    def close(self):
        """End voting: post the last ballots, then the challenged ones with no names."""
        self._must_be_open()
        self.post_batch()
        self._closed = True
        # Sorting by fingerprint hides the order they were made in. Someone who watched the voters
        # come and go could otherwise match each ranking to a voter.
        ballots = sorted(self._spoiled, key=lambda item: ballot_fingerprint(item["ballot"]))
        body = {"station": self._station, "ballots": ballots}
        return self._board.post("spoiled_batch", "station", body, self._signing_key)

    def _used_fingerprints(self):
        posted = [
            item
            for entry in self._board.entries
            if entry["type"] == "ballot_batch"
            for item in entry["body"]["ballots"]
        ]
        return {ballot_fingerprint(item["ballot"]) for item in posted + self._ready}

    def _must_be_open(self):
        if self._closed:
            raise BallotError("the poll is closed")
