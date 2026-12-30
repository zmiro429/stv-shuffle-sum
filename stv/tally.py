"""The encrypted STV count: Shuffle-Sum (docs/crypto.md, section 8, and docs/stv-rules.md).

The trustees run the whole count on encrypted ballots. The key trick: shuffle the columns of one
ballot, then decrypt one row. The row is always 1..m in a random order, which says nothing about the
voter, but it lets us act on "the first choice" without anyone learning who that is.

A ballot here is in candidate order: a dict from each remaining candidate to their encrypted rank.
Every ballot also has an encrypted weight.
"""

from itertools import repeat

from stv.board import BoardError, ballot_fingerprint
from stv.booth import BallotError, check_cast_ballot
from stv.fiat_shamir import big_to_hex, hex_to_big
from stv.mixnet import proofs_from_data, proofs_to_data, shuffle, verify_shuffle
from stv.threshold import combine, make_share, share_from_data, share_to_data, verify_share


class TallyError(RuntimeError):
    """The count can't start or can't go on. It never continues with a wrong value."""


class Trustee:
    """One trustee's secrets, and the two things a trustee does in the count."""

    def __init__(self, key, key_share, signing_key):
        self.index = key_share.trustee
        self.signing_key = signing_key
        self._key = key
        self._key_share = key_share

    def make_shuffles(self, lists, election_id, names, map_function):
        """Shuffle each list. Returns (shuffled items, proofs) for each."""
        public_key = self._key.public_key
        if len(lists) == 1:  # one long list: use the CPU cores inside the shuffle instead
            return [shuffle(public_key, lists[0], election_id, names[0], self.index, map_function)]
        return list(map_function(
            shuffle, repeat(public_key), lists, repeat(election_id), names, repeat(self.index)
        ))

    def make_shares(self, ciphertexts, election_id, names, map_function):
        """One decryption share for each ciphertext."""
        return list(map_function(
            make_share, repeat(self._key), repeat(self._key_share), ciphertexts,
            repeat(election_id), names,
        ))


class Tally:
    """Runs the count and posts every step on the board.

    trustees are the ones who are online. At least `threshold` of them must be honest.

    shortcut: all trustees run in one process, so each posted step is checked once for everybody.
    Trustees on separate computers must each run these checks themselves before they decrypt.
    """

    def __init__(self, board, key, trustees, authority_key, map_function=map):
        self._board = board
        self._setup = board.entries[0]["body"]
        self._election_id = self._setup["election_id"]
        self._key = key
        self._public_key = key.public_key
        self._trustees = trustees
        self._authority_key = authority_key
        self._map = map_function
        self.valid_ballots = 0
        self.invalid_ballots = 0  # found while still encrypted, so nobody knows whose they were

    def run(self):
        """Count the election (docs/stv-rules.md, "Algorithm"). Returns the final_result body."""
        seats, denominator = self._setup["seats"], self._setup["transfer_denominator"]
        ballots = self._prepare(accepted_ballots(self._board, self._public_key))
        weights = [self._public_key.encrypt_public(1) for _ in ballots]
        self.valid_ballots = len(ballots)
        if 2 * len(ballots) * denominator ** (seats - 1) >= self._public_key.modulus:
            raise TallyError("the key is too small for the tallies of this election")

        quota = len(ballots) // (seats + 1) + 1
        scale = 1
        continuing = [candidate["index"] for candidate in self._setup["candidates"]]
        elected, number = [], 0

        while _count_goes_on(elected, continuing, seats):
            number += 1
            first = self._first_preferences(number, ballots, weights)
            tallies = self._tallies(number, first, continuing)
            winners, loser = decide(tallies, quota * scale)
            removed = winners or [loser]
            result = {
                "round": number,
                "scale": big_to_hex(scale),
                "quota_scaled": big_to_hex(quota * scale),
                "tallies": [{"candidate": c, "tally": big_to_hex(tallies[c])} for c in continuing],
                "elected": winners,
                "eliminated": [] if winners else [loser],
                "transfers": [],
            }
            elected += winners
            continuing = [c for c in continuing if c not in removed]
            if winners and len(elected) < seats:
                transfers = {
                    c: denominator * (tallies[c] - quota * scale) // tallies[c] for c in winners
                }
                result["transfers"] = [{"candidate": c, "a": a} for c, a in transfers.items()]
                weights = [self._reweight(row, transfers, denominator) for row in first]
                scale *= denominator
            self._board.post("round_result", "authority", result, self._authority_key)
            if _count_goes_on(elected, continuing, seats):
                ballots = self._remove(number, ballots, removed)

        filled = continuing if len(elected) < seats else []
        final = {"elected": elected + filled, "filled": filled}
        self._board.post("final_result", "authority", final, self._authority_key)
        return final

    # The steps of the count (docs/crypto.md, section 8)

    def _prepare(self, cast):
        """Mix across voters, then put each ballot in candidate order (variant of Protocol 4)."""
        if not cast:
            return []
        [mixed] = self._shuffle("mix-voters", 0, [cast])
        columns = [
            [(candidate, self._public_key.encrypt_public(rank)) for rank, candidate in enumerate(ballot, 1)]
            for ballot in mixed
        ]
        columns = self._shuffle("P4.1", 0, columns)
        candidates = self._decrypt_column("P4.2", 0, columns, 0)

        # On a valid ballot, the decrypted row has every candidate exactly once.
        everyone = [candidate["index"] for candidate in self._setup["candidates"]]
        ballots = [
            _by_candidate(row, ballot, everyone)
            for row, ballot in zip(candidates, columns)
            if sorted(row) == everyone
        ]
        self.invalid_ballots = len(cast) - len(ballots)
        return ballots

    def _first_preferences(self, number, ballots, weights):
        """Protocol 2: each ballot's weight for its current first choice, and 0 for the others."""
        pk = self._public_key
        # Steps 1-4: shuffle, decrypt the ranks, and sort by rank.
        columns = [[(pk.encrypt_public(c), rank) for c, rank in ballot.items()] for ballot in ballots]
        columns = self._shuffle("P2.2", number, columns)
        ranks = self._decrypt_column("P2.3", number, columns, 1)
        by_rank = [_sort_by(row, ballot) for row, ballot in zip(ranks, columns)]

        # Steps 5-9: give rank 1 the weight, shuffle again, decrypt the candidates, sort back.
        # The paper shuffles the ranks along too. We don't need them again: `ballots` has them.
        nothing = pk.encrypt_public(0)
        columns = [
            [(candidate, weight if i == 0 else nothing) for i, (candidate, _) in enumerate(ballot)]
            for ballot, weight in zip(by_rank, weights)
        ]
        columns = self._shuffle("P2.7", number, columns)
        candidates = self._decrypt_column("P2.8", number, columns, 0)
        return [
            _by_candidate(row, columns_, ballot)
            for row, columns_, ballot in zip(candidates, columns, ballots)
        ]

    def _tallies(self, number, first_preferences, continuing):
        """Protocol 1b: add up the weights for each candidate, and decrypt only the totals."""
        totals = [self._public_key.add(row[c] for row in first_preferences) for c in continuing]
        return dict(zip(continuing, self._decrypt("P1b.5", number, totals)))

    def _reweight(self, row, transfers, denominator):
        """Protocol 1c: the ballot's new weight, without learning which candidate it counted for."""
        return self._public_key.add(
            self._public_key.multiply(transfers.get(c, denominator), weight)
            for c, weight in row.items()
        )

    def _remove(self, number, ballots, removed):
        """Protocols 1d, 3 and 4: take candidates off every ballot, and move the others up."""
        pk = self._public_key
        # Protocol 3: tag the removed candidates with an encrypted 1, then sort by rank.
        columns = [
            [(pk.encrypt_public(c), rank, pk.encrypt_public(int(c in removed))) for c, rank in ballot.items()]
            for ballot in ballots
        ]
        columns = self._shuffle("P3.3", number, columns)
        ranks = self._decrypt_column("P3.4", number, columns, 1)
        by_rank = [_sort_by(row, ballot) for row, ballot in zip(ranks, columns)]

        # Protocol 1d, step 4: subtract from each rank the number of tags up to that rank.
        columns = []
        for ballot in by_rank:
            tags, new_ballot = pk.encrypt_public(0), []
            for rank, (candidate, _, tag) in enumerate(ballot, 1):
                tags = pk.add([tags, tag])
                new_ballot.append((candidate, pk.subtract(pk.encrypt_public(rank), tags)))
            columns.append(new_ballot)

        # Protocol 4: shuffle, decrypt the candidates, and sort back. Then drop the removed ones.
        columns = self._shuffle("P4.1", number, columns)
        candidates = self._decrypt_column("P4.2", number, columns, 0)
        return [
            {
                c: rank
                for c, rank in _by_candidate(row, columns_, ballot).items()
                if c not in removed
            }
            for row, columns_, ballot in zip(candidates, columns, ballots)
        ]

    # Working with the trustees

    def _shuffle(self, step, number, lists):
        """The trustees shuffle in turn. A shuffle that doesn't check out is ignored."""
        if not lists:
            return []
        names = _names(step, number, lists)
        honest = 0
        for trustee in self._trustees:
            made = trustee.make_shuffles(lists, self._election_id, names, self._map)
            body = {
                "trustee": trustee.index,
                "step": step,
                "round": number,
                "shuffled": [_to_hex(items) for items, _ in made],
                "proof": {
                    "scheme": "abe-permutation-network",
                    "shuffles": [proofs_to_data(proofs) for _, proofs in made],
                },
            }
            posted = self._post("tally_shuffle", trustee, body)
            if posted is None or len(posted["shuffled"]) != len(lists):
                continue
            shuffled = [_from_hex(items) for items in posted["shuffled"]]
            if self._shuffles_are_valid(lists, shuffled, posted["proof"], names, trustee.index):
                lists = shuffled
                honest += 1
        # Fewer than `threshold` trustees may be corrupt, so among this many at least one is honest.
        if honest < self._key.threshold:
            raise TallyError(f"only {honest} valid shuffles for {step} in round {number}")
        return lists

    def _shuffles_are_valid(self, lists, shuffled, proof, names, trustee):
        proofs = [proofs_from_data(data) for data in proof["shuffles"]]
        if len(proofs) != len(lists):
            return False  # a list without a proof could have been replaced
        fixed = (repeat(self._election_id), names, repeat(trustee))
        if len(lists) == 1:
            return verify_shuffle(
                self._public_key, lists[0], shuffled[0], proofs[0], self._election_id, names[0],
                trustee, self._map,
            )
        return all(self._map(verify_shuffle, repeat(self._public_key), lists, shuffled, proofs, *fixed))

    def _decrypt(self, step, number, ciphertexts):
        """Decrypt with the first trustees whose shares check out. Bad shares are ignored."""
        if not ciphertexts:
            return []
        names = _names(step, number, ciphertexts)
        valid = [{} for _ in ciphertexts]  # for each ciphertext: trustee -> share
        for trustee in self._trustees:
            if all(len(shares) >= self._key.threshold for shares in valid):
                break
            made = trustee.make_shares(ciphertexts, self._election_id, names, self._map)
            body = {
                "trustee": trustee.index,
                "step": step,
                "round": number,
                "shares": [share_to_data(share) for share in made],
            }
            posted = self._post("tally_decryption", trustee, body)
            if posted is None:
                continue
            shares = [share_from_data(trustee.index, data) for data in posted["shares"]]
            checks = self._map(
                verify_share, repeat(self._key), ciphertexts, shares, repeat(self._election_id), names
            )
            for found, share, is_valid in zip(valid, shares, checks):
                if is_valid and len(found) < self._key.threshold:
                    found[trustee.index] = share.value
        if any(len(shares) < self._key.threshold for shares in valid):
            raise TallyError(f"not enough valid decryption shares for {step} in round {number}")
        return list(self._map(combine, repeat(self._key), valid))

    def _decrypt_column(self, step, number, lists, position):
        """Decrypt one ciphertext of every item, and keep the lists apart."""
        values = iter(self._decrypt(step, number, [item[position] for items in lists for item in items]))
        return [[next(values) for _ in items] for items in lists]

    def _post(self, entry_type, trustee, body):
        try:
            entry = self._board.post(entry_type, f"trustee-{trustee.index}", body, trustee.signing_key)
        except BoardError:
            return None  # the board refused it, so for everyone else it never happened
        return entry["body"]


def accepted_ballots(board, public_key):
    """The encrypted ballots to count: every cast ballot whose voter wasn't excluded.

    A bad ballot stops the count instead of vanishing silently. The authority must exclude it in
    its eligibility ruling, with a public reason.
    """
    setup = board.entries[0]["body"]
    bodies = {}
    for entry in board.entries:
        bodies.setdefault(entry["type"], []).append(entry["body"])
    if "eligibility_ruling" not in bodies:
        raise TallyError("the authority has not posted its eligibility ruling")
    if "tally_shuffle" in bodies:
        raise TallyError("the count has already started")

    excluded = {item["voter"] for item in bodies["eligibility_ruling"][0]["excluded"]}
    spoiled = {
        ballot_fingerprint(item["ballot"])
        for body in bodies.get("spoiled_batch", [])
        for item in body["ballots"]
    }
    accepted, voters, fingerprints = [], set(), set()
    for item in (item for body in bodies.get("ballot_batch", []) for item in body["ballots"]):
        voter, fingerprint = item["voter"], ballot_fingerprint(item["ballot"])
        if voter in excluded:
            continue
        try:
            check_cast_ballot(setup, public_key, item)
        except BallotError as error:
            raise TallyError(f"{voter}'s ballot: {error}") from error
        if voter in voters:
            raise TallyError(f"{voter} has two ballots")
        if fingerprint in fingerprints:
            raise TallyError(f"{voter}'s ballot is a copy of another one")
        if fingerprint in spoiled:
            raise TallyError(f"{voter}'s ballot was challenged, so it can't be cast")
        voters.add(voter)
        fingerprints.add(fingerprint)
        accepted.append(tuple(hex_to_big(text) for text in item["ballot"]))
    return accepted


def decide(tallies, quota_scaled):
    """Steps 2-4 of a round in docs/stv-rules.md. Returns (winners, loser); one of them is empty."""
    winners = [c for c in sorted(tallies) if tallies[c] >= quota_scaled]
    if winners:
        return winners, None
    lowest = min(tallies.values())
    return [], min(c for c in tallies if tallies[c] == lowest)  # a tie goes against the smallest


def _count_goes_on(elected, continuing, seats):
    return len(elected) < seats and len(continuing) > seats - len(elected)


def _sort_by(numbers, columns):
    """Sort a ballot's columns by a decrypted row, which must be exactly 1..m."""
    if sorted(numbers) != list(range(1, len(columns) + 1)):
        raise TallyError("a decrypted row is not a ranking")
    return [column for _, column in sorted(zip(numbers, columns))]


def _by_candidate(numbers, columns, candidates):
    """Match each candidate with the second ciphertext of their column, in candidate order."""
    if sorted(numbers) != sorted(candidates):
        raise TallyError("a decrypted row does not list the candidates")
    return {candidate: column[1] for candidate, column in sorted(zip(numbers, columns))}


def _names(step, number, items):
    """A different name for every single proof in the count."""
    return [f"{step}/round-{number}/{i}" for i in range(len(items))]


def _to_hex(items):
    return [[big_to_hex(value) for value in item] for item in items]


def _from_hex(items):
    return [tuple(hex_to_big(text) for text in item) for item in items]
