"""The bulletin board, and people who try to tamper with it."""

import json

import pytest

from stv.board import Board, BoardError, ballot_fingerprint, make_receipt, receipt_is_valid
from stv.signing import new_signing_key, public_hex, sign, signature_is_valid

KEYS = {
    name: new_signing_key()
    for name in ("authority", "dealer", "station", "board", "trustee-1", "trustee-2", "trustee-3")
}
AUTHORITY_PK = public_hex(KEYS["authority"])


def setup_body(**changes):
    body = {
        "election_id": "test",
        "candidates": [{"index": 1, "name": "Alder"}, {"index": 2, "name": "Birch"}],
        "seats": 1,
        "transfer_denominator": 1000,
        "threshold": 2,
        "trustees": [
            {"index": i, "sign_pk": public_hex(KEYS[f"trustee-{i}"]), "enc_pk": "00"} for i in (1, 2, 3)
        ],
        "dealer_sign_pk": public_hex(KEYS["dealer"]),
        "station_sign_pk": public_hex(KEYS["station"]),
        "board_sign_pk": public_hex(KEYS["board"]),
        "booths": [{"id": "booth-1", "sign_pk": "00"}],
        "encryption": "paillier",
        "modulus_bits": 2048,
        "hash": "SHA-256",
        "signature_scheme": "Ed25519",
    }
    return {**body, **changes}


def totals_body(check_ins=3):
    return {"totals": [{"station": "s1", "check_ins": check_ins}]}


def decryption_body(trustee):
    proof = {"a": "1", "b": "1", "z": "1"}
    share = {"target": "tally/1", "share": "1", "proof": proof}
    return {"trustee": trustee, "step": "P1b", "round": 1, "input": 0, "shares": [share]}


def spoiled_body():
    return {"station": "s1", "ballots": []}


def fill(board):
    board.post("election_setup", "authority", setup_body(), KEYS["authority"])
    board.post("spoiled_batch", "station", spoiled_body(), KEYS["station"])
    board.post("station_totals", "authority", totals_body(), KEYS["authority"])
    board.post("tally_decryption", "trustee-2", decryption_body(2), KEYS["trustee-2"])
    return board


@pytest.fixture
def board():
    return fill(Board(AUTHORITY_PK))


@pytest.fixture
def path(tmp_path):
    fill(Board(AUTHORITY_PK, tmp_path / "board.jsonl"))
    return tmp_path / "board.jsonl"


def refuse(board, entry_type, author, body, key, message):
    """Posting this must fail, and must leave the board as it was."""
    before = (len(board.entries), board.head)
    with pytest.raises(BoardError, match=message):
        board.post(entry_type, author, body, KEYS[key])
    assert (len(board.entries), board.head) == before


# Normal use


def test_entries_are_numbered_and_chained(board):
    assert [entry["seq"] for entry in board.entries] == [0, 1, 2, 3]
    assert board.entries[0]["prev_hash"] == "0" * 64
    assert len({entry["prev_hash"] for entry in board.entries} | {board.head}) == 5


def test_a_saved_board_loads_the_same_and_can_continue(path):
    board = Board(AUTHORITY_PK, path)
    assert len(board.entries) == 4
    board.post("tally_decryption", "trustee-1", decryption_body(1), KEYS["trustee-1"])
    again = Board(AUTHORITY_PK, path)
    assert (again.entries, again.head) == (board.entries, board.head)


def test_changing_an_object_after_posting_does_not_change_the_board():
    board = Board(AUTHORITY_PK)
    body = setup_body()
    board.post("election_setup", "authority", body, KEYS["authority"])
    body["seats"] = 99
    assert board.entries[0]["body"]["seats"] == 1


# Entries the board must refuse


def test_only_the_named_author_can_sign(board):
    refuse(board, "spoiled_batch", "station", spoiled_body(), "dealer", "signature is not station's")


def test_a_trustee_cannot_post_as_another_trustee(board):
    refuse(board, "tally_decryption", "trustee-1", decryption_body(2), "trustee-1", "can't post as")


def test_an_unknown_trustee_is_refused(board):
    refuse(board, "tally_decryption", "trustee-9", decryption_body(9), "trustee-1", "not in election_setup")


def test_an_author_cannot_post_someone_elses_entry_type(board):
    refuse(board, "round_result", "station", {}, "station", "wrong format")


def test_the_setup_must_come_first():
    refuse(Board(AUTHORITY_PK), "station_totals", "authority", totals_body(), "authority", "first entry")


def test_a_different_authority_cannot_start_the_election():
    refuse(Board(AUTHORITY_PK), "election_setup", "authority", setup_body(), "dealer", "signature")


def test_one_time_entries_cannot_be_replaced(board):
    refuse(board, "election_setup", "authority", setup_body(seats=2), "authority", "already")
    refuse(board, "station_totals", "authority", totals_body(9), "authority", "already")


def test_a_wrong_format_is_refused(board):
    refuse(board, "spoiled_batch", "station", {"station": "s1"}, "station", "wrong format")
    refuse(board, "spoiled_batch", "station", {**spoiled_body(), "extra": 1}, "station", "wrong format")
    refuse(board, "spoiled_batch", "station", {**spoiled_body(), "station": "s\n"}, "station", "newlines")
    with pytest.raises(BoardError, match="canonical"):
        board.append({**board.entries[1], "seq": 4.0})


@pytest.mark.parametrize("changes, message", [
    ({"threshold": 4}, "threshold"),
    ({"candidates": [{"index": 1, "name": "A"}, {"index": 1, "name": "B"}]}, "candidates"),
    ({"booths": [{"id": "b", "sign_pk": "00"}, {"id": "b", "sign_pk": "11"}]}, "booths"),
])
def test_an_impossible_setup_is_refused(changes, message):
    refuse(Board(AUTHORITY_PK), "election_setup", "authority", setup_body(**changes), "authority", message)


def test_an_old_entry_cannot_be_replayed(board):
    with pytest.raises(BoardError, match="seq"):
        board.append(board.entries[1])


def test_an_entry_from_another_election_cannot_be_replayed(board):
    other = Board(AUTHORITY_PK)
    other.post("election_setup", "authority", setup_body(election_id="other"), KEYS["authority"])
    entry = other.post("spoiled_batch", "station", spoiled_body(), KEYS["station"])
    here = Board(AUTHORITY_PK)
    here.post("election_setup", "authority", setup_body(), KEYS["authority"])
    with pytest.raises(BoardError, match="prev_hash"):
        here.append(entry)


# Tampering with the saved file


def edit(path, change):
    lines = path.read_bytes().splitlines()
    path.write_bytes(b"".join(line + b"\n" for line in change(lines)))


@pytest.mark.parametrize("change", [
    lambda lines: [lines[0], lines[1].replace(b'"s1"', b'"s2"'), *lines[2:]],
    lambda lines: [lines[0], *lines[2:]],
    lambda lines: [lines[0], lines[2], lines[1], lines[3]],
    lambda lines: [*lines, lines[3]],
    lambda lines: [*lines[:3], lines[3].replace(b'":', b'": ')],
    lambda lines: [*lines[:3], b"not json"],
], ids=["edited", "removed", "reordered", "duplicated", "reformatted", "garbage"])
def test_tampering_with_the_file_is_caught(path, change):
    edit(path, change)
    with pytest.raises(BoardError):
        Board(AUTHORITY_PK, path)


def test_a_half_written_entry_is_caught(path):
    path.write_bytes(path.read_bytes()[:-10])
    with pytest.raises(BoardError, match="incomplete"):
        Board(AUTHORITY_PK, path)


def test_even_the_signer_cannot_rewrite_an_old_entry(path):
    """The authority re-signs a changed entry. Its signature is fine, but the chain breaks."""
    def rewrite(lines):
        entry = json.loads(lines[2])
        del entry["signature"]
        entry["body"] = totals_body(check_ins=99)
        entry["signature"] = sign(KEYS["authority"], entry)
        return [*lines[:2], json.dumps(entry, sort_keys=True, separators=(",", ":")).encode(), lines[3]]

    edit(path, rewrite)
    with pytest.raises(BoardError, match="prev_hash"):
        Board(AUTHORITY_PK, path)


def test_dropping_the_newest_entries_only_shows_in_the_head(path):
    """A known limit: the shorter board is valid by itself, so observers must compare heads."""
    head = Board(AUTHORITY_PK, path).head
    edit(path, lambda lines: lines[:-1])
    assert Board(AUTHORITY_PK, path).head != head


# Signatures and receipts


def test_a_signature_has_exactly_one_accepted_form():
    signature = sign(KEYS["board"], {"x": 1})
    pk = public_hex(KEYS["board"])
    assert signature_is_valid(pk, {"x": 1}, signature)
    for value, bad in [({"x": 2}, signature), ({"x": 1}, signature + "\n"), ({"x": 1}, ""), ({"x": 1}, "zz" * 64)]:
        assert not signature_is_valid(pk, value, bad)


def test_the_voters_receipt(board):
    pk = public_hex(KEYS["board"])
    receipt = make_receipt(KEYS["board"], "test", ballot_fingerprint(["1a", "2b"]), board.head)
    assert receipt_is_valid(pk, receipt)
    assert not receipt_is_valid(pk, {**receipt, "fingerprint": ballot_fingerprint(["1a", "2c"])})
    assert not receipt_is_valid(public_hex(KEYS["dealer"]), receipt)


def test_the_fingerprint_depends_on_the_order_of_the_choices():
    assert ballot_fingerprint(["1a", "2b"]) != ballot_fingerprint(["2b", "1a"])
