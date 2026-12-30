"""One voting day: honest voters, dishonest voters and a cheating booth."""

import pytest

from stv.board import Board, ballot_fingerprint
from stv.booth import BallotError, Booth, _encrypt, check_cast_ballot, check_spoiled_ballot
from stv.dealer import deal
from stv.desk import Desk, PollBook
from stv.fiat_shamir import big_to_hex, hex_to_big
from stv.signing import new_signing_key, public_hex
from stv.threshold import decrypt, make_share
from tests.test_board import AUTHORITY_PK, KEYS, setup_body

BOOTH_KEY = new_signing_key()
RANKING = [3, 1, 5, 2, 4]


@pytest.fixture(scope="module")
def dealt():
    return deal(modulus_bits=256)


@pytest.fixture(scope="module")
def pk(dealt):
    return dealt[0].public_key


@pytest.fixture
def setup():
    return setup_body(
        candidates=[{"index": i, "name": f"Candidate {i}"} for i in range(1, 6)],
        booths=[{"id": "booth-1", "sign_pk": public_hex(BOOTH_KEY)}],
    )


@pytest.fixture
def booth(setup, pk):
    return Booth(setup, pk, "booth-1", BOOTH_KEY)


@pytest.fixture
def board(setup):
    board = Board(AUTHORITY_PK)
    board.post("election_setup", "authority", setup, KEYS["authority"])
    return board


@pytest.fixture
def poll_book():
    return PollBook([f"V{i}" for i in range(20)])


@pytest.fixture
def desk(board, setup, pk, poll_book):
    return Desk(board, setup, pk, poll_book, "s1", KEYS["station"])


def make(booth, action="cast", ranking=RANKING):
    booth.print_ballot(ranking)
    return getattr(booth, action)()


def vote(desk, booth, voter, ranking=RANKING):
    desk.check_in(voter)
    desk.cast(voter, make(booth, "cast", ranking))


# The booth


def test_the_ballot_encrypts_the_ranking(dealt, pk, booth):
    key, key_shares = dealt
    printed = booth.print_ballot(RANKING)

    def open_one(text):
        c = hex_to_big(text)
        return decrypt(key, c, [make_share(key, s, c, "t", "t") for s in key_shares[:3]], "t", "t")

    assert [open_one(text) for text in printed["ballot"]] == RANKING
    assert printed["fingerprint"] == ballot_fingerprint(printed["ballot"])


def test_the_same_ranking_never_looks_the_same(booth):
    first, second = make(booth), make(booth)
    assert not set(first["ballot"]) & set(second["ballot"])


def test_a_cast_ballot_reveals_nothing_but_the_ciphertexts(booth):
    assert set(make(booth)) == {"ballot", "booth", "booth_signature"}
    assert booth._session is None  # the ranking and the randomness are gone


def test_the_printout_comes_before_the_choice_and_does_not_change(booth):
    printed = booth.print_ballot(RANKING)
    assert booth.cast()["ballot"] == printed["ballot"]


@pytest.mark.parametrize("ranking", [[1, 2, 3, 4], [1, 2, 3, 4, 4], [1, 2, 3, 4, 6], [0, 1, 2, 3, 4], []])
def test_an_incomplete_ranking_is_refused(booth, ranking):
    with pytest.raises(BallotError, match="every candidate"):
        booth.print_ballot(ranking)


def test_each_printout_gets_exactly_one_choice(booth):
    with pytest.raises(BallotError, match="no printed ballot"):
        booth.cast()
    booth.print_ballot(RANKING)
    with pytest.raises(BallotError, match="hasn't chosen"):
        booth.print_ballot(RANKING)
    booth.spoil()
    with pytest.raises(BallotError, match="no printed ballot"):
        booth.cast()


# The Benaloh challenge


def test_an_honest_booth_passes_the_challenge(setup, pk, booth):
    spoiled = make(booth, "spoil")
    assert spoiled["ranking"] == RANKING
    check_spoiled_ballot(setup, pk, spoiled)


def test_a_booth_that_swaps_two_choices_is_caught(setup, pk):
    """It encrypts 1 first instead of 3, but tells the voter it encrypted their ranking."""
    class CheatingBooth(Booth):
        def print_ballot(self, ranking):
            swapped = [ranking[1], ranking[0], *ranking[2:]]
            printed = super().print_ballot(swapped)
            ballot, _, randomness = self._session
            self._session = (ballot, list(ranking), randomness)
            return printed

    spoiled = make(CheatingBooth(setup, pk, "booth-1", BOOTH_KEY), "spoil")
    with pytest.raises(BallotError, match="encrypted something else"):
        check_spoiled_ballot(setup, pk, spoiled)


@pytest.mark.parametrize("change", [
    {"ranking": [1, 3, 5, 2, 4]},
    {"ranking": [3, 1, 5, 2, 2]},
    {"randomness": ["1"] * 5},
    {"randomness": ["1"] * 4},
    {"randomness": ["0"] * 5},
    {"randomness": ["01"] * 5},
    {"booth": "booth-9"},
    {"booth_signature": "00" * 64},
])
def test_a_changed_spoiled_ballot_is_caught(setup, pk, booth, change):
    with pytest.raises(BallotError):
        check_spoiled_ballot(setup, pk, {**make(booth, "spoil"), **change})


def test_missing_randomness_cannot_hide_the_end_of_a_ballot(setup, pk, booth):
    """If only the first four choices were compared, the fifth could be anything."""
    printed = booth.print_ballot(RANKING)["ballot"]
    ballot, ranking, randomness = booth._session
    booth._session = (ballot[:4], ranking, randomness[:4])
    assert len(printed) == 5
    with pytest.raises(BallotError, match="its own randomness"):
        check_spoiled_ballot(setup, pk, booth.spoil())


def test_an_honestly_opened_but_invalid_ranking_is_caught(setup, pk, booth):
    """The booth encrypts candidate 1 five times and admits it. The encryption itself is correct."""
    booth.print_ballot(RANKING)
    randomness = [pk.random_unit() for _ in range(5)]
    booth._session = (_encrypt(pk, [1] * 5, randomness), [1] * 5, randomness)
    with pytest.raises(BallotError, match="every candidate"):
        check_spoiled_ballot(setup, pk, booth.spoil())


def test_a_ballot_names_the_booth_that_made_it(setup, pk, booth):
    """Even if two booths wrongly share a key, a ballot can't be moved from one to the other."""
    twins = [{"id": name, "sign_pk": public_hex(BOOTH_KEY)} for name in ("booth-1", "booth-2")]
    with pytest.raises(BallotError, match="did not sign"):
        check_cast_ballot({**setup, "booths": twins}, pk, {**make(booth), "booth": "booth-2"})


# Dishonest voters


def refuse(desk, voter, scanned, message):
    with pytest.raises(BallotError, match=message):
        desk.cast(voter, scanned)


def test_a_challenged_ballot_cannot_be_cast(desk, booth):
    """Its randomness is known, so casting it would let the voter prove their vote to a buyer."""
    desk.check_in("V1")
    refuse(desk, "V1", make(booth, "spoil"), "did not sign this ballot as cast")


def test_a_ballot_made_at_home_cannot_be_cast(desk, setup, pk):
    fake_booth = Booth(setup, pk, "booth-1", new_signing_key())
    desk.check_in("V1")
    refuse(desk, "V1", make(fake_booth), "did not sign")


def test_someone_elses_ballot_cannot_be_copied(desk, booth):
    copied = make(booth)
    desk.check_in("V1")
    desk.cast("V1", copied)
    desk.check_in("V2")
    refuse(desk, "V2", copied, "already been cast")
    desk.post_batch()
    refuse(desk, "V2", copied, "already been cast")


def test_a_re_encrypted_copy_cannot_be_cast(desk, booth, pk):
    """Anyone can make a copy look new, but then the booth's signature no longer fits."""
    original = make(booth)
    copy = [big_to_hex(pk.re_encrypt(hex_to_big(c), pk.random_unit())) for c in original["ballot"]]
    desk.check_in("V1")
    refuse(desk, "V1", {**original, "ballot": copy}, "did not sign")


def test_a_ballot_from_another_election_cannot_be_cast(desk, setup, pk):
    other = Booth({**setup, "election_id": "last year"}, pk, "booth-1", BOOTH_KEY)
    desk.check_in("V1")
    refuse(desk, "V1", make(other), "did not sign")


def test_nobody_votes_twice_or_without_checking_in(desk, booth):
    refuse(desk, "V1", make(booth), "hasn't checked in")
    vote(desk, booth, "V1")
    refuse(desk, "V1", make(booth), "already voted")
    with pytest.raises(BallotError, match="already checked in"):
        desk.check_in("V1")


def test_checking_in_at_a_second_station_fails(desk, board, setup, pk, poll_book):
    desk.check_in("V1")
    with pytest.raises(BallotError, match="already checked in"):
        Desk(board, setup, pk, poll_book, "s2", KEYS["station"]).check_in("V1")


def test_a_refused_ballot_does_not_use_up_the_vote(desk, booth):
    desk.check_in("V1")
    refuse(desk, "V1", make(booth, "spoil"), "did not sign")
    desk.cast("V1", make(booth))
    assert not desk.waiting


@pytest.mark.parametrize("ballot, message", [
    (["1"] * 4, "wrong number"), (["0"] * 5, "invalid ciphertext"), (["0a"] * 5, "written correctly"),
])
def test_a_malformed_ballot_is_refused_even_if_a_booth_signed_it(setup, pk, booth, ballot, message):
    booth.print_ballot(RANKING)
    booth._session = (ballot, RANKING, [])
    with pytest.raises(BallotError, match=message):
        check_cast_ballot(setup, pk, booth.cast())


# The desk and the board


def test_a_voting_day_ends_up_on_the_board(desk, board, booth, setup, pk):
    vote(desk, booth, "V1")
    vote(desk, booth, "stranger")
    first = desk.post_batch()
    vote(desk, booth, "V2")
    spoiled = [make(booth, "spoil") for _ in range(6)]
    for item in spoiled:
        desk.keep_spoiled(item)
    assert all(entry["type"] != "spoiled_batch" for entry in board.entries)
    last = desk.close()

    assert [(b["voter"], b["provisional"]) for b in first["body"]["ballots"]] == [("V1", False), ("stranger", True)]
    batches = [entry["body"] for entry in board.entries if entry["type"] == "ballot_batch"]
    assert [body["batch"] for body in batches] == [0, 1]
    assert sum(len(body["ballots"]) for body in batches) == desk.check_ins == 3
    for body in batches:
        for item in body["ballots"]:
            check_cast_ballot(setup, pk, item)
    assert len(last["body"]["ballots"]) == 6
    for item in last["body"]["ballots"]:
        check_spoiled_ballot(setup, pk, item)


def test_spoiled_ballots_hide_who_made_them_and_when(desk, booth):
    made = [make(booth, "spoil") for _ in range(8)]
    for item in made:
        desk.keep_spoiled(item)
    posted = desk.close()["body"]["ballots"]
    assert posted == sorted(made, key=lambda item: ballot_fingerprint(item["ballot"]))
    assert not any("voter" in item for item in posted)


def test_extra_data_on_a_scanned_ballot_never_reaches_the_board(desk, booth):
    desk.check_in("V1")
    desk.cast("V1", {**make(booth), "ranking": RANKING})
    assert "ranking" not in desk.post_batch()["body"]["ballots"][0]


def test_a_cheating_booths_spoiled_ballot_is_noticed_at_once(desk, booth):
    with pytest.raises(BallotError):
        desk.keep_spoiled({**make(booth, "spoil"), "ranking": [1, 3, 5, 2, 4]})


def test_a_voter_who_leaves_without_casting_is_noticed(desk, booth):
    desk.check_in("V1")
    vote(desk, booth, "V2")
    desk.close()
    assert list(desk.waiting) == ["V1"]


def test_nothing_happens_after_the_poll_closes(desk, booth):
    desk.check_in("V1")
    desk.close()
    for action in (
        lambda: desk.check_in("V2"), lambda: desk.cast("V1", make(booth)),
        lambda: desk.keep_spoiled(make(booth, "spoil")), desk.close,
    ):
        with pytest.raises(BallotError, match="closed"):
            action()


def test_posting_no_ballots_does_nothing(desk, board):
    assert desk.post_batch() is None
    assert len(board.entries) == 1


@pytest.mark.parametrize("candidates", [2, 3, 12])
def test_any_number_of_candidates(setup, pk, candidates):
    setup = {**setup, "candidates": [{"index": i, "name": str(i)} for i in range(1, candidates + 1)]}
    booth = Booth(setup, pk, "booth-1", BOOTH_KEY)
    ranking = list(range(candidates, 0, -1))
    check_cast_ballot(setup, pk, make(booth, "cast", ranking))
    check_spoiled_ballot(setup, pk, make(booth, "spoil", ranking))


def test_the_encryption_is_the_one_in_the_docs(pk):
    assert _encrypt(pk, [2], [3]) == [big_to_hex(pk.encrypt(2, 3))]
