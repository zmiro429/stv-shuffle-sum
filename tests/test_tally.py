"""The encrypted count must match the plaintext one exactly, even when trustees cheat."""

import json
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

import pytest

from stv.board import Board
from stv.booth import Booth, _encrypt
from stv.dealer import deal
from stv.fiat_shamir import hex_to_big
from stv.signing import new_signing_key, public_hex
from stv.tally import (
    Tally,
    TallyError,
    Trustee,
    _by_candidate,
    _names,
    _sort_by,
    accepted_ballots,
    decide,
)
from tests.test_board import AUTHORITY_PK, KEYS, setup_body
from tools.test_elections import count, random_groups

BOOTH_KEY = new_signing_key()
# Election 09 has 200 voters, so it is too slow for this suite. The simulation runs it.
ELECTIONS = sorted((Path(__file__).parent.parent / "test-elections").glob("0[1-8]*.json"))


@pytest.fixture(scope="module")
def dealt():
    """3 trustees, any 2 of whom can decrypt. The 128-bit key is only for speed."""
    return deal(modulus_bits=128, trustees=3, threshold=2)


@pytest.fixture(scope="module")
def many_cores():
    with ProcessPoolExecutor() as pool:
        yield partial(pool.map, chunksize=4)


def make_board(dealt, candidates, seats, rankings, excluded=()):
    """A board after voting: one cast ballot for each ranking. Rankings may be invalid."""
    pk = dealt[0].public_key
    setup = setup_body(
        candidates=[{"index": i, "name": f"C{i}"} for i in range(1, candidates + 1)],
        seats=seats,
        booths=[{"id": "booth-1", "sign_pk": public_hex(BOOTH_KEY)}],
    )
    board = Board(AUTHORITY_PK)
    board.post("election_setup", "authority", setup, KEYS["authority"])
    booth = Booth(setup, pk, "booth-1", BOOTH_KEY)
    ballots = []
    for i, ranking in enumerate(rankings):
        booth._session = (_encrypt(pk, ranking, [pk.random_unit() for _ in ranking]), ranking, [])
        ballots.append({"voter": f"V{i}", "provisional": False, **booth.cast()})
    if ballots:
        body = {"station": "s1", "batch": 0, "ballots": ballots}
        board.post("ballot_batch", "station", body, KEYS["station"])
    ruling = {"excluded": [{"voter": voter, "reason": "not registered"} for voter in excluded]}
    board.post("eligibility_ruling", "authority", ruling, KEYS["authority"])
    return board


def make_trustees(dealt, indices=(1, 2), kind=Trustee):
    key, key_shares = dealt
    return [kind(key, key_shares[i - 1], KEYS[f"trustee-{i}"]) for i in indices]


def run(dealt, board, trustees=None, map_function=map):
    tally = Tally(board, dealt[0], trustees or make_trustees(dealt), KEYS["authority"], map_function)
    return tally, tally.run()


def posted_rounds(board):
    """The round results on the board, in the format of the test elections."""
    rounds = []
    for entry in board.entries:
        if entry["type"] == "round_result":
            body = entry["body"]
            rounds.append({
                **body,
                "scale": hex_to_big(body["scale"]),
                "quota_scaled": hex_to_big(body["quota_scaled"]),
                "tallies": [
                    {"candidate": t["candidate"], "tally": hex_to_big(t["tally"])} for t in body["tallies"]
                ],
            })
    return rounds


def expected_rounds(expected):
    """The same rounds without the exact fractions, which are only there for people to read."""
    return [
        {**r, "transfers": [{"candidate": t["candidate"], "a": t["a"]} for t in r["transfers"]]}
        for r in expected["rounds"]
    ]


def assert_same(tally, board, final, expected):
    assert posted_rounds(board) == expected_rounds(expected)
    assert final == {"elected": expected["elected"], "filled": expected["filled"]}
    assert board.entries[-1]["body"] == final
    assert tally.valid_ballots == expected["valid_ballots"]


# The right result


@pytest.mark.parametrize("path", ELECTIONS, ids=lambda path: path.stem)
def test_the_encrypted_count_matches_the_known_result(dealt, many_cores, path):
    election = json.loads(path.read_text(encoding="utf-8"))
    m = len(election["candidates"])
    rankings = [b["ranking"] for b in election["ballots"] for _ in range(b["count"])]
    # The desk already refuses a ballot with a missing candidate. The count has to find the rest.
    rankings = [ranking for ranking in rankings if len(ranking) == m]
    board = make_board(dealt, m, election["seats"], rankings)
    tally, final = run(dealt, board, map_function=many_cores)
    assert_same(tally, board, final, election["expected"])
    assert tally.invalid_ballots == len(rankings) - tally.valid_ballots


@pytest.mark.parametrize("voters, candidates, seats", [(0, 3, 1), (1, 2, 1), (9, 6, 3), (12, 7, 4), (5, 2, 3)])
def test_other_sizes_match_the_plaintext_counter(dealt, many_cores, voters, candidates, seats):
    groups = random_groups(7, voters, [candidates + 3 - i for i in range(candidates)])
    rankings = [ranking for ranking, n in groups for _ in range(n)]
    board = make_board(dealt, candidates, seats, rankings)
    tally, final = run(dealt, board, map_function=many_cores)
    assert_same(tally, board, final, count(candidates, seats, groups, 1000))


@pytest.mark.parametrize("tallies, quota, expected", [
    ({1: 5, 2: 3}, 5, ([1], None)),
    ({1: 6, 2: 5, 3: 0}, 5, ([1, 2], None)),
    ({1: 4, 2: 3, 3: 3}, 5, ([], 2)),
    ({3: 1, 2: 1}, 5, ([], 2)),
])
def test_decide(tallies, quota, expected):
    assert decide(tallies, quota) == expected


# Secrecy


def test_decrypted_rows_are_in_a_random_order(dealt, many_cores, monkeypatch):
    """Twelve identical ballots. If a row were tied to the ranking, all twelve would look the same."""
    rows = {}
    original = Tally._decrypt_column

    def spy(self, step, number, lists, position):
        values = original(self, step, number, lists, position)
        rows.setdefault(step, []).append(values)
        return values

    monkeypatch.setattr(Tally, "_decrypt_column", spy)
    # Two rounds: nobody reaches the quota with a tie of 6 against 6, so all steps are used.
    board = make_board(dealt, 5, 1, [[1, 2, 3, 4, 5]] * 6 + [[5, 4, 3, 2, 1]] * 6)
    run(dealt, board, map_function=many_cores)
    assert set(rows) == {"P4.2", "P2.3", "P2.8", "P3.4"}
    for step, tables in rows.items():
        for ballots in tables:
            if len(ballots[0]) >= 4:  # with so few orders, repeats are normal below that
                assert len({tuple(row) for row in ballots}) > 6, step


def test_the_board_only_names_voters_before_the_count(dealt):
    board = make_board(dealt, 3, 1, [[1, 2, 3], [2, 1, 3], [1, 3, 2]])
    before = len(board.entries)
    run(dealt, board)
    assert '"V' not in json.dumps(board.entries[before:])


# Dishonest and missing trustees


class SwapsVotes(Trustee):
    """Replaces the first item by a copy of the second, and keeps the honest proofs."""

    def make_shuffles(self, *args):
        made = super().make_shuffles(*args)
        items, proofs = made[0]
        return [([items[1], *items[1:]], proofs), *made[1:]]


class LiesWhenDecrypting(Trustee):
    def make_shares(self, *args):
        first, *others = super().make_shares(*args)
        return [type(first)(first.trustee, first.value + 1, first.a, first.b, first.z), *others]


class SkipsSome(Trustee):
    """Does less work than asked, hoping that nobody counts."""

    def make_shuffles(self, *args):
        return super().make_shuffles(*args)[:-1] or [([], [])]

    def make_shares(self, *args):
        return super().make_shares(*args)[:-1]


RANKINGS = [[1, 2, 3], [1, 3, 2], [2, 3, 1], [3, 2, 1], [2, 1, 3]]
EXPECTED = count(3, 1, [(ranking, 1) for ranking in RANKINGS], 1000)


@pytest.mark.parametrize("kind", [SwapsVotes, LiesWhenDecrypting, SkipsSome])
def test_one_cheating_trustee_cannot_change_or_stop_the_count(dealt, kind):
    board = make_board(dealt, 3, 1, RANKINGS)
    trustees = make_trustees(dealt, [1], kind) + make_trustees(dealt, [2, 3])
    tally, final = run(dealt, board, trustees)
    assert_same(tally, board, final, EXPECTED)


@pytest.mark.parametrize("kind", [SwapsVotes, LiesWhenDecrypting, SkipsSome])
def test_the_count_stops_when_too_few_trustees_are_honest(dealt, kind):
    board = make_board(dealt, 3, 1, RANKINGS)
    trustees = make_trustees(dealt, [1, 2], kind) + make_trustees(dealt, [3])
    with pytest.raises(TallyError, match="valid"):
        run(dealt, board, trustees)
    assert board.entries[-1]["type"] != "final_result"


def drop_last_proof_and_replace_ballot(body):
    body["proof"]["shuffles"].pop()
    body["shuffled"][-1] = body["shuffled"][0]


def drop_last_ballot(body):
    body["shuffled"].pop()


@pytest.mark.parametrize("cheat", [drop_last_proof_and_replace_ballot, drop_last_ballot])
def test_every_ballot_in_a_shuffle_needs_its_own_proof(dealt, monkeypatch, cheat):
    """Trustee 1 tampers with what it posts when each ballot is shuffled separately."""
    original = Tally._post

    def tampered(self, entry_type, trustee, body):
        if entry_type == "tally_shuffle" and trustee.index == 1 and len(body["shuffled"]) > 1:
            cheat(body)
        return original(self, entry_type, trustee, body)

    monkeypatch.setattr(Tally, "_post", tampered)
    board = make_board(dealt, 3, 1, RANKINGS)
    tally, final = run(dealt, board, make_trustees(dealt, [1, 2, 3]))
    assert_same(tally, board, final, EXPECTED)


def test_a_row_that_is_not_a_ranking_stops_the_count():
    """Correct proofs rule this out. If it ever happened, counting on would give a wrong result."""
    columns = [(1, 2), (3, 4)]
    assert _sort_by([2, 1], columns) == [(3, 4), (1, 2)]
    assert _by_candidate([5, 3], columns, [3, 5]) == {3: 4, 5: 2}
    with pytest.raises(TallyError):
        _sort_by([1, 1], columns)
    with pytest.raises(TallyError):
        _by_candidate([5, 5], columns, [3, 5])


def test_every_proof_in_the_count_has_its_own_name():
    names = [n for step in ("P2.2", "P4.1") for number in (1, 2, 11) for n in _names(step, number, range(12))]
    assert len(set(names)) == len(names)


def test_one_trustee_alone_cannot_count(dealt):
    with pytest.raises(TallyError, match="only 1 valid shuffles"):
        run(dealt, make_board(dealt, 3, 1, RANKINGS), make_trustees(dealt, [1]))


def test_a_trustee_the_board_refuses_is_skipped(dealt):
    """Trustee 1 signs with the wrong key, so none of its entries reach the board."""
    key, key_shares = dealt
    stranger = Trustee(key, key_shares[0], new_signing_key())
    board = make_board(dealt, 3, 1, RANKINGS)
    tally, final = run(dealt, board, [stranger, *make_trustees(dealt, [2, 3])])
    assert_same(tally, board, final, EXPECTED)
    assert not any(entry["author"] == "trustee-1" for entry in board.entries)


# Which ballots are counted


def test_excluded_voters_are_not_counted(dealt):
    board = make_board(dealt, 3, 1, [[1, 2, 3]] * 2 + [[3, 2, 1]] * 3, excluded=["V2", "V3"])
    tally, final = run(dealt, board)
    assert (tally.valid_ballots, final["elected"]) == (3, [1])


def post_ballots(board, ballots, batch=1):
    board.post("ballot_batch", "station", {"station": "s1", "batch": batch, "ballots": ballots}, KEYS["station"])


@pytest.mark.parametrize("change, message", [
    (lambda ballot: ballot, "two ballots"),
    (lambda ballot: {**ballot, "voter": "V9"}, "copy of another"),
    (lambda ballot: {**ballot, "voter": "V9", "ballot": ballot["ballot"][::-1]}, "did not sign"),
])
def test_a_ballot_the_station_should_have_refused_stops_the_count(dealt, change, message):
    board = make_board(dealt, 3, 1, RANKINGS)
    post_ballots(board, [change(board.entries[1]["body"]["ballots"][0])])
    with pytest.raises(TallyError, match=message):
        run(dealt, board)


def test_a_challenged_ballot_is_never_counted(dealt):
    """The booth wrongly signs the same ballot twice: once to spoil it and once to cast it."""
    board = make_board(dealt, 3, 1, [])
    pk, setup = dealt[0].public_key, board.entries[0]["body"]
    booth = Booth(setup, pk, "booth-1", BOOTH_KEY)
    booth.print_ballot([1, 2, 3])
    session = booth._session
    cast = booth.cast()
    booth._session = session
    post_ballots(board, [{"voter": "V1", "provisional": False, **cast}])
    board.post("spoiled_batch", "station", {"station": "s1", "ballots": [booth.spoil()]}, KEYS["station"])
    with pytest.raises(TallyError, match="was challenged"):
        run(dealt, board)


def test_the_count_waits_for_the_ruling_and_runs_once(dealt):
    board = Board(AUTHORITY_PK)
    board.post("election_setup", "authority", setup_body(), KEYS["authority"])
    with pytest.raises(TallyError, match="eligibility ruling"):
        accepted_ballots(board, dealt[0].public_key)
    board = make_board(dealt, 3, 1, RANKINGS)
    run(dealt, board)
    with pytest.raises(TallyError, match="already started"):
        run(dealt, board)


def test_a_key_that_is_too_small_is_refused(dealt):
    with pytest.raises(TallyError, match="too small"):
        run(dealt, make_board(dealt, 20, 15, [list(range(1, 21))]))
