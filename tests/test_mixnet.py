"""The mixnet, and trustees who try to change votes while they shuffle."""

import random
import secrets
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from itertools import permutations
from math import ceil, log2

import pytest

from stv.board import Board
from stv.dealer import deal
from stv.fiat_shamir import CHALLENGE_BITS, big_to_hex, hex_to_big
from stv import mixnet
from stv.mixnet import (
    PASS,
    SwitchProof,
    _challenge,
    _commitments,
    _prove_switch,
    _ratios,
    proofs_from_data,
    proofs_to_data,
    route,
    shuffle,
    verify_shuffle,
)
from stv.paillier import PublicKey
from stv.threshold import decrypt, make_share
from tests.test_board import AUTHORITY_PK, KEYS, setup_body

CONTEXT = {"election_id": "test", "step": "mix-voters", "trustee": 1}
VOTES = [(1, 10), (2, 20), (3, 30), (4, 40), (5, 50)]


@pytest.fixture(scope="module")
def dealt():
    return deal(modulus_bits=256)


@pytest.fixture(scope="module")
def pk(dealt):
    return dealt[0].public_key


@pytest.fixture(scope="module")
def open_items(dealt):
    """Decrypt every item, which only a test may do."""
    key, key_shares = dealt

    def open_one(c):
        return decrypt(key, c, [make_share(key, s, c, "test", "t") for s in key_shares[:3]], "test", "t")

    return lambda items: [tuple(open_one(c) for c in item) for item in items]


def lock(pk, items):
    return [tuple(pk.encrypt(x, pk.random_unit()) for x in item) for item in items]


@pytest.fixture(scope="module")
def items(pk):
    return lock(pk, VOTES)


@pytest.fixture(scope="module")
def shuffled(pk, items):
    return shuffle(pk, items, **CONTEXT)


# The network


def run_network(order):
    wires = list(range(len(order)))
    for i, j, swap in route(order):
        if swap:
            wires[i], wires[j] = wires[j], wires[i]
    return wires


@pytest.mark.parametrize("n", range(8))
def test_the_network_can_make_every_order(n):
    assert all(run_network(order) == list(order) for order in permutations(range(n)))


@pytest.mark.parametrize("n", [9, 16, 33, 100, 200, 1001])
def test_the_network_works_for_long_lists(n):
    order = random.Random(n).sample(range(n), n)  # test data, so random is fine here
    assert run_network(order) == order


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6, 7, 31, 200])
def test_the_wires_do_not_depend_on_the_secret_order(n):
    def wires(order):
        return [(i, j) for i, j, _ in route(order)]

    assert wires(random.Random(n).sample(range(n), n)) == wires(range(n))


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 200])
def test_the_number_of_switches_matches_the_docs(n):
    assert len(route(range(n))) == sum(ceil(log2(i)) for i in range(2, n + 1))


# Honest shuffles


def test_a_shuffle_keeps_every_item_and_hides_it(pk, items, shuffled, open_items):
    out, proofs = shuffled
    assert sorted(open_items(out)) == VOTES
    assert not {c for item in items for c in item} & {c for item in out for c in item}
    assert verify_shuffle(pk, items, out, proofs, **CONTEXT)


@pytest.mark.parametrize("n, width", [(0, 1), (1, 1), (2, 1), (2, 3), (3, 2), (12, 1)])
def test_any_number_of_items_and_any_width(pk, n, width, open_items):
    votes = [tuple(range(i, i + width)) for i in range(n)]
    before = lock(pk, votes)
    out, proofs = shuffle(pk, before, **CONTEXT)
    assert sorted(open_items(out)) == votes
    assert verify_shuffle(pk, before, out, proofs, **CONTEXT)


def test_five_trustees_shuffle_in_turn(pk, items, open_items):
    current = items
    for trustee in range(1, 6):
        out, proofs = shuffle(pk, current, "test", "mix-voters", trustee)
        assert verify_shuffle(pk, current, out, proofs, "test", "mix-voters", trustee)
        current = out
    assert sorted(open_items(current)) == VOTES


def test_a_process_pool_gives_a_valid_shuffle(pk, items, open_items):
    with ProcessPoolExecutor(2) as pool:
        out, proofs = shuffle(pk, items, **CONTEXT, map_function=pool.map)
        assert verify_shuffle(pk, items, out, proofs, **CONTEXT, map_function=pool.map)
        assert not verify_shuffle(pk, items, out[::-1], proofs, **CONTEXT, map_function=pool.map)
    assert sorted(open_items(out)) == VOTES


def test_the_order_really_changes(pk, open_items):
    """With 12 items, the same order twice has a chance of 1 in 479 million."""
    votes = [(i,) for i in range(12)]
    first, second = (open_items(shuffle(pk, lock(pk, votes), **CONTEXT)[0]) for _ in range(2))
    assert first != second


@pytest.mark.parametrize("swap", [False, True])
def test_passing_and_swapping_give_proofs_of_the_same_shape(pk, swap):
    inputs, proof = one_switch(pk, swap)
    assert verify_shuffle(pk, inputs, proof.outputs, [proof], **CONTEXT)
    assert [len(z) for z in proof.answers] == [4, 4]


# Cheating trustees


def one_switch(pk, swap, tamper=lambda outputs: outputs):
    """A single switch on two items. tamper changes the outputs before they are proved."""
    inputs = tuple(lock(pk, VOTES[:2]))
    moved = (inputs[1], inputs[0]) if swap else inputs
    randomness = [[pk.random_unit() for _ in item] for item in moved]
    outputs = tuple(
        tuple(pk.re_encrypt(c, rho) for c, rho in zip(item, rhos)) for item, rhos in zip(moved, randomness)
    )
    outputs = tamper(outputs)
    return inputs, _prove_switch(pk, inputs, outputs, swap, randomness, ("test", "mix-voters", 1, 0))


@pytest.mark.parametrize("swap", [False, True])
@pytest.mark.parametrize("cheat", ["change a vote", "copy an item", "mix parts of two items"])
def test_a_trustee_cannot_prove_a_dishonest_switch(pk, swap, cheat):
    def tamper(outputs):
        (a, b), (c, d) = outputs
        return {
            "change a vote": ((pk.add([a, pk.encrypt_public(1)]), b), (c, d)),
            "copy an item": ((a, b), (a, b)),
            "mix parts of two items": ((a, d), (c, b)),
        }[cheat]

    inputs, proof = one_switch(pk, swap, tamper)
    assert not verify_shuffle(pk, inputs, proof.outputs, [proof], **CONTEXT)


def test_faking_both_branches_fails(pk):
    """Any one branch can be faked by choosing its challenge first. Two would need luck with SHA-256."""
    inputs = tuple(lock(pk, VOTES[:2]))
    outputs = tuple(lock(pk, [(9, 9), (9, 9)]))
    fake = SwitchProof(
        outputs,
        challenges=tuple(secrets.randbelow(2**CHALLENGE_BITS) for _ in range(2)),
        answers=tuple(tuple(pk.random_unit() for _ in range(4)) for _ in range(2)),
    )
    assert not verify_shuffle(pk, inputs, outputs, [fake], **CONTEXT)


def test_a_trustee_cannot_skip_part_of_an_item(pk, monkeypatch):
    """The trustee changes the last ciphertext and proves only the other three."""
    def change_last(outputs):
        (a, b), (c, d) = outputs
        return (a, b), (c, pk.add([d, pk.encrypt_public(1)]))

    monkeypatch.setattr(mixnet, "_ratios", lambda *args: _ratios(*args)[:3])
    inputs, proof = one_switch(pk, False, change_last)
    monkeypatch.undo()
    assert not verify_shuffle(pk, inputs, proof.outputs, [proof], **CONTEXT)


def test_a_trustee_cannot_drop_part_of_an_item(pk):
    """The outputs keep only the first ciphertext of each item. Extra answers hide the gap."""
    inputs = tuple(lock(pk, VOTES[:2]))
    rhos = [[pk.random_unit()], [pk.random_unit()]]
    outputs = tuple((pk.re_encrypt(item[0], rho[0]),) for item, rho in zip(inputs, rhos))
    proof = _prove_switch(pk, inputs, outputs, False, rhos, ("test", "mix-voters", 1, 0))
    padded = replace(proof, answers=tuple((*z[:2], 1, 1) for z in proof.answers))
    assert not verify_shuffle(pk, inputs, padded.outputs, [padded], **CONTEXT)


def test_a_huge_challenge_cannot_be_used_to_forge_a_proof(pk):
    """Challenges only have to add up mod 2^256. If they could be longer, the trustee could pick
    one that also equals an earlier guess mod N, and prove anything."""
    n, size = pk.modulus, 2**CHALLENGE_BITS
    inputs, outputs = tuple(lock(pk, VOTES[:2])), tuple(lock(pk, [(9, 9), (9, 9)]))
    ratios = [_ratios(pk, inputs, outputs, branch) for branch in (0, 1)]
    guesses = [secrets.randbelow(size) for _ in range(2)]
    answers = [[pk.random_unit() for _ in range(4)] for _ in range(2)]
    commitments = [_commitments(pk, *parts) for parts in zip(ratios, guesses, answers)]
    e = _challenge(pk, inputs, outputs, commitments, ("test", "mix-voters", 1, 0))

    needed = (e - guesses[1]) % size
    steps = (needed - guesses[PASS]) * pow(n, -1, size) % size
    huge = guesses[PASS] + n * steps  # = needed mod 2^256, and = the guess mod N
    answers[PASS] = [z * pow(u, steps, n) % n for z, u in zip(answers[PASS], ratios[PASS])]
    forged = SwitchProof(outputs, (huge, guesses[1]), tuple(tuple(z) for z in answers))
    assert not verify_shuffle(pk, inputs, outputs, [forged], **CONTEXT)


def test_the_hash_covers_everything_public(pk):
    context = ("test", "mix-voters", 1, 0)
    args = [pk, ((1,), (2,)), ((3,), (4,)), [[5], [6]], context]
    changes = [
        (0, PublicKey(35)), (1, ((9,), (2,))), (2, ((3,), (9,))), (3, [[5], [9]]),
        (4, ("x", *context[1:])), (4, ("test", "x", 1, 0)), (4, ("test", "mix-voters", 2, 0)),
        (4, ("test", "mix-voters", 1, 7)),
    ]
    seen = {_challenge(*args)}
    for position, value in changes:
        seen.add(_challenge(*[value if i == position else arg for i, arg in enumerate(args)]))
    assert len(seen) == 1 + len(changes)


def test_the_result_must_match_the_proof(pk, items, shuffled):
    out, proofs = shuffled
    other = lock(pk, VOTES)
    assert not verify_shuffle(pk, items, [other[0], *out[1:]], proofs, **CONTEXT)
    assert not verify_shuffle(pk, items, [out[1], out[0], *out[2:]], proofs, **CONTEXT)
    assert not verify_shuffle(pk, items, out[:-1], proofs, **CONTEXT)
    assert not verify_shuffle(pk, other, out, proofs, **CONTEXT)


def test_every_switch_needs_its_own_proof(pk, items, shuffled):
    out, proofs = shuffled
    assert not verify_shuffle(pk, items, out, proofs[:-1], **CONTEXT)
    assert not verify_shuffle(pk, items, out, [*proofs, proofs[-1]], **CONTEXT)
    assert not verify_shuffle(pk, items, out, [proofs[1], proofs[0], *proofs[2:]], **CONTEXT)
    assert not verify_shuffle(pk, items, items, [], **CONTEXT)


@pytest.mark.parametrize("name, other", [("election_id", "x"), ("step", "x"), ("trustee", 2)])
def test_a_shuffle_proof_cannot_be_reused_elsewhere(pk, items, shuffled, name, other):
    assert not verify_shuffle(pk, items, *shuffled, **{**CONTEXT, name: other})


def bump(pair, row, column=None):
    """The same nested tuple with one number increased by 1."""
    changed = [list(x) if isinstance(x, tuple) else x for x in pair]
    if column is None:
        changed[row] += 1
    else:
        changed[row][column] += 1
    return tuple(tuple(x) if isinstance(x, list) else x for x in changed)


@pytest.mark.parametrize("row", [0, 1])
def test_changing_any_number_in_a_proof_is_caught(pk, row):
    inputs, proof = one_switch(pk, True)
    forged = [replace(proof, challenges=bump(proof.challenges, row))]
    forged += [replace(proof, answers=bump(proof.answers, row, column)) for column in range(4)]
    for bad in forged:
        assert not verify_shuffle(pk, inputs, bad.outputs, [bad], **CONTEXT)


@pytest.mark.parametrize("change", [
    lambda pk, p: {"outputs": ((0, 0), (0, 0))},
    lambda pk, p: {"outputs": p.outputs[:1]},
    lambda pk, p: {"outputs": tuple(item[:1] for item in p.outputs)},
    lambda pk, p: {"answers": tuple(z[:3] for z in p.answers)},
    lambda pk, p: {"answers": ((0,) * 4, p.answers[1])},
    lambda pk, p: {"answers": (tuple(z + pk.modulus for z in p.answers[0]), p.answers[1])},
    lambda pk, p: {"challenges": (p.challenges[0] + 2**CHALLENGE_BITS, p.challenges[1])},
    lambda pk, p: {"challenges": (*p.challenges, 0)},
], ids=["zeros", "one output", "narrow", "short answers", "zero answers", "z too big", "e too big", "extra e"])
def test_malformed_proofs_are_rejected_without_crashing(pk, change):
    inputs, proof = one_switch(pk, False)
    bad = replace(proof, **change(pk, proof))
    assert not verify_shuffle(pk, inputs, bad.outputs, [bad], **CONTEXT)


@pytest.mark.parametrize("bad", [[()], [(0,)], [(222,), (222, 222)]])
def test_malformed_items_are_refused(pk, bad):
    with pytest.raises(ValueError):
        shuffle(pk, bad, **CONTEXT)
    assert not verify_shuffle(pk, bad, bad, [], **CONTEXT)


# On the bulletin board


def test_a_shuffle_survives_the_bulletin_board(pk, items, shuffled):
    out, proofs = shuffled
    board = Board(AUTHORITY_PK)
    board.post("election_setup", "authority", setup_body(), KEYS["authority"])
    body = {
        "trustee": 1, "step": "mix-voters", "round": 0,
        "shuffled": [[[big_to_hex(c) for c in item] for item in out]],
        "proof": {"scheme": "abe-permutation-network", "shuffles": [proofs_to_data(proofs)]},
    }
    posted = board.post("tally_shuffle", "trustee-1", body, KEYS["trustee-1"])
    read = proofs_from_data(posted["body"]["proof"]["shuffles"][0])
    assert read == proofs
    assert verify_shuffle(pk, items, out, read, **CONTEXT)


@pytest.mark.parametrize("text", ["", "0a", "A", "-1", "1\n", " 1", "0x1", "1_0"])
def test_a_number_has_only_one_accepted_hex_form(text):
    with pytest.raises(ValueError):
        hex_to_big(text)
