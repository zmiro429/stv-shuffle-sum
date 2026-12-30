"""Abe's mixnet: shuffle encrypted items and prove that nothing changed (docs/crypto.md, section 5).

An item is a tuple of ciphertexts that moves as one unit, such as one ballot or one column of a
ballot. The items run along wires through a network of small switches. A switch takes two wires,
re-encrypts both items, and either passes them straight or swaps them. For each switch, the trustee
proves "I passed or swapped these two items, and changed nothing else" without saying which.
"""

import secrets
from dataclasses import dataclass
from itertools import repeat

from stv.fiat_shamir import CHALLENGE_BITS, big_to_hex, challenge, hex_to_big

PASS, SWAP = 0, 1  # the two branches of a switch's proof
CHALLENGE_RANGE = 2**CHALLENGE_BITS


@dataclass(frozen=True)
class SwitchProof:
    """What a trustee posts for one switch. Each pair holds the PASS part, then the SWAP part."""

    outputs: tuple  # the two re-encrypted items (y0, y1)
    challenges: tuple  # e_pass and e_swap
    answers: tuple  # one list of z values for each branch


# The network


def route(order, wires=None):
    """The switches that rearrange a list so that output k is the item from input order[k].

    Returns (wire, other wire, swap?) for each switch, in the order to apply them. The wires depend
    only on the length of the list, so anyone can work them out without knowing the secret order.
    This is Waksman's network, which needs the fewest switches known and works for any length.
    """
    n = len(order)
    wires = list(range(n)) if wires is None else wires
    if n < 2:
        return []
    if n == 2:
        return [(wires[0], wires[1], order[0] == 1)]

    # Pair up the inputs. A first switch sends one of each pair to the top half and the other to
    # the bottom half. With an odd length, the last input goes straight to the bottom half.
    in_bottom = _inputs_for_bottom_half(order)
    half = n // 2
    first = [(wires[2 * i], wires[2 * i + 1], 2 * i in in_bottom) for i in range(half)]
    top_wires = [wires[2 * i] for i in range(half)]
    bottom_wires = [wires[2 * i + 1] for i in range(half)]

    # Pair up the outputs the same way. A last switch puts each pair in the right order.
    top_order, bottom_order, last = [], [], []
    for out in range(0, n - 1, 2):
        from_top, from_bottom = order[out], order[out + 1]
        swap = from_top in in_bottom
        if swap:
            from_top, from_bottom = from_bottom, from_top
        top_order.append(from_top // 2)
        bottom_order.append(from_bottom // 2)
        last.append((wires[out], wires[out + 1], swap))
    if n % 2 == 1:
        bottom_wires.append(wires[-1])
        bottom_order.append(order[-1] // 2)
    else:
        last.pop()  # _inputs_for_bottom_half makes sure the last pair never needs a swap

    return first + route(top_order, top_wires) + route(bottom_order, bottom_wires) + last


def _inputs_for_bottom_half(order):
    """Choose which inputs go through the bottom half, so that every pair is split.

    Two inputs that share a first switch must go to different halves, and so must two items that
    share a last switch. Placing one item therefore decides its partner, whose place decides
    another, and so on. We follow that chain until it ends, then start the next one.
    """
    n = len(order)
    output_of = {item: out for out, item in enumerate(order)}
    bottom, decided = set(), set()
    # The last output is always wired to the bottom half, so its chain has to come first.
    for start in [order[-1], *range(n)]:
        item = start
        while item not in decided:
            bottom.add(item)
            partner = item ^ 1  # 0 and 1 are partners, 2 and 3, and so on
            decided.update((item, partner))
            if partner >= n:
                break  # with an odd length, the last input has no partner
            # The partner goes to the top half, so whoever leaves next to it goes to the bottom.
            item = order[output_of[partner] ^ 1]
    return bottom


# Shuffling


def shuffle(public_key, items, election_id, step, trustee, map_function=map):
    """One trustee's shuffle. Returns the shuffled items and one SwitchProof per switch.

    The secret order and randomness are never returned. `step` must be different for every shuffle
    in the election, so that no proof fits anywhere else. Pass a process pool's map as map_function
    to use many CPU cores.
    """
    items = [tuple(item) for item in items]
    if not _well_formed(public_key, items):
        raise ValueError("every item needs the same number of valid ciphertexts, at least one")

    # Step 1: pick the order itself at random. Random switch settings would favor some orders.
    order = list(range(len(items)))
    secrets.SystemRandom().shuffle(order)

    switches = route(order)

    # Step 2: re-encrypt both items of each switch, and pass or swap them. The slow part doesn't
    # depend on the items, so all of it can be computed first, in parallel.
    width = len(items[0]) if items else 0
    randomness = [
        [[public_key.random_unit() for _ in range(width)] for _ in range(2)] for _ in switches
    ]
    random_parts = iter(map_function(
        public_key.random_part, [rho for switch in randomness for item in switch for rho in item]
    ))
    wires, inputs, outputs = list(items), [], []
    for i, j, swap in switches:
        before = (wires[i], wires[j])
        moved = (before[1], before[0]) if swap else before
        after = tuple(
            tuple(c * next(random_parts) % public_key.modulus_squared for c in item) for item in moved
        )
        inputs.append(before)
        outputs.append(after)
        wires[i], wires[j] = after

    # Step 3: prove every switch.
    swaps = [swap for _, _, swap in switches]
    contexts = [(election_id, step, trustee, number) for number in range(len(switches))]
    proofs = list(map_function(
        _prove_switch, repeat(public_key), inputs, outputs, swaps, randomness, contexts
    ))
    return wires, proofs


def verify_shuffle(
    public_key, items, shuffled, proofs, election_id, step, trustee, map_function=map
):
    """Anyone can check a shuffle by following the items through the network, switch by switch."""
    items, shuffled = [tuple(item) for item in items], [tuple(item) for item in shuffled]
    if not _well_formed(public_key, items):
        return False
    switches = route(range(len(items)))  # any order gives the same wires
    if len(proofs) != len(switches):
        return False

    wires, inputs = list(items), []
    for (i, j, _), proof in zip(switches, proofs):
        if len(proof.outputs) != 2:
            return False
        inputs.append((wires[i], wires[j]))
        wires[i], wires[j] = proof.outputs
    contexts = [(election_id, step, trustee, number) for number in range(len(switches))]
    checks = map_function(_verify_switch, repeat(public_key), inputs, proofs, contexts)
    return all(checks) and wires == shuffled


def _well_formed(public_key, items):
    return len({len(item) for item in items}) <= 1 and all(
        item and all(public_key.is_ciphertext(c) for c in item) for item in items
    )


# The proof for one switch


def _prove_switch(public_key, inputs, outputs, swap, randomness, context):
    """An OR proof: "I passed" or "I swapped". We prove the true branch and fake the false one.

    The hash fixes only the sum of the two challenges. So the prover can choose one of them early,
    which is enough to fake one branch, but not both. Nobody can tell which one was faked.
    """
    true, false = (SWAP, PASS) if swap else (PASS, SWAP)
    n, n2 = public_key.modulus, public_key.modulus_squared
    ratios = [_ratios(public_key, inputs, outputs, branch) for branch in (PASS, SWAP)]
    challenges, answers, commitments = [None, None], [None, None], [None, None]

    # False branch: choose the challenge and the answers first, then the commitments that fit them.
    challenges[false] = secrets.randbelow(CHALLENGE_RANGE)
    answers[false] = [public_key.random_unit() for _ in ratios[false]]
    commitments[false] = _commitments(
        public_key, ratios[false], challenges[false], answers[false]
    )

    # True branch: commit first, then answer whatever challenge is left over.
    masks = [public_key.random_unit() for _ in ratios[true]]
    commitments[true] = [pow(w, n, n2) for w in masks]
    e = _challenge(public_key, inputs, outputs, commitments, context)
    challenges[true] = (e - challenges[false]) % CHALLENGE_RANGE
    secrets_used = [rho for item in randomness for rho in item]  # ratio = rho^N, in this order
    answers[true] = [
        w * pow(rho, challenges[true], n) % n for w, rho in zip(masks, secrets_used)
    ]
    return SwitchProof(outputs, tuple(challenges), tuple(tuple(z) for z in answers))


def _verify_switch(public_key, inputs, proof, context):
    width = len(inputs[0])
    if not len(proof.challenges) == len(proof.answers) == 2:
        return False
    if any(len(item) != width for item in proof.outputs) or not _well_formed(public_key, proof.outputs):
        return False
    if any(len(z) != 2 * width for z in proof.answers):
        return False
    if not all(0 <= e < CHALLENGE_RANGE for e in proof.challenges):
        return False
    if not all(0 < z < public_key.modulus for answers in proof.answers for z in answers):
        return False

    # The commitments aren't posted, to save space. We work out the only ones that fit the answers.
    # If they aren't what the prover hashed, the challenges won't add up.
    commitments = [
        _commitments(
            public_key,
            _ratios(public_key, inputs, proof.outputs, branch),
            proof.challenges[branch],
            proof.answers[branch],
        )
        for branch in (PASS, SWAP)
    ]
    e = _challenge(public_key, inputs, proof.outputs, commitments, context)
    return sum(proof.challenges) % CHALLENGE_RANGE == e


def _ratios(public_key, inputs, outputs, branch):
    """u = y / x for every ciphertext, if the switch did what this branch claims.

    When the claim is true, y is x re-encrypted, so u = rho^N: an encryption of zero.
    """
    expected = (inputs[1], inputs[0]) if branch == SWAP else inputs
    return [
        public_key.subtract(y, x)
        for output_item, input_item in zip(outputs, expected)
        for y, x in zip(output_item, input_item)
    ]


def _commitments(public_key, ratios, e, answers):
    """a = z^N * u^(-e), which is the check z^N = a * u^e solved for a."""
    n, n2 = public_key.modulus, public_key.modulus_squared
    return [pow(z, n, n2) * pow(u, -e, n2) % n2 for z, u in zip(answers, ratios)]


def _challenge(public_key, inputs, outputs, commitments, context):
    election_id, step, trustee, number = context
    statement = {
        "modulus": big_to_hex(public_key.modulus),
        "trustee": trustee,
        "switch": number,
        "inputs": _to_hex(inputs),
        "outputs": _to_hex(outputs),
    }
    return challenge(election_id, "tally_shuffle", step, statement, _to_hex(commitments))


# The proof on the bulletin board


def proofs_to_data(proofs):
    """The JSON form of a shuffle's proofs (docs/bulletin-board.md, "Abe switch proof")."""
    return [
        {
            "outputs": _to_hex(proof.outputs),
            "challenges": [big_to_hex(e) for e in proof.challenges],
            "answers": _to_hex(proof.answers),
        }
        for proof in proofs
    ]


def proofs_from_data(data):
    """Read proofs that the board has already checked against the schema."""
    return [
        SwitchProof(
            _from_hex(switch["outputs"]),
            tuple(hex_to_big(e) for e in switch["challenges"]),
            _from_hex(switch["answers"]),
        )
        for switch in data
    ]


def _to_hex(rows):
    return [[big_to_hex(value) for value in row] for row in rows]


def _from_hex(rows):
    return tuple(tuple(hex_to_big(text) for text in row) for row in rows)
