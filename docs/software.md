# How the software is built

This explains the code: what each file does, how the files fit together, and what is still missing.
For the election itself, read [`architecture.md`](architecture.md). For the math, read
[`crypto.md`](crypto.md).

Status on 2026-12-30: everything works except the verifier, the simulation and the UI. Everything marked *planned* is
designed but not written.

## The idea in four sentences

The software is a Python package, `stv/`. Each party in the election (booth, trustees, authority) is
a set of functions that reads the bulletin board, does its step, and posts a signed result. Apart
from the paper receipt a voter carries to the desk, everything they share goes through the board. So
at the end, anyone can read the board and check the whole election.

## The layers

Each file uses only files below it.

```mermaid
flowchart TD
  UI[UI<br/><i>planned</i>] --> SIM
  SIM[simulation.py<br/><i>planned</i>] --> DESK & TALLY & VER & DEAL
  DESK[desk.py] --> BOOTH[booth.py]
  TALLY[tally.py] --> MIX & BOOTH
  VER[verifier.py<br/><i>planned</i>] --> MIX & BOOTH
  MIX[mixnet.py]
  BOOTH & DESK & TALLY & VER --> BOARD[board.py]
  TALLY & VER --> THR[threshold.py]
  BOOTH & MIX --> PAI[paillier.py]
  MIX --> FS[fiat_shamir.py]
  DEAL[dealer.py] --> PAI
  THR --> FS
  BOARD --> SIG[signing.py] --> FS
```

## What each file does

| File | Job | Main functions |
| --- | --- | --- |
| [`paillier.py`](../stv/paillier.py) | Encrypts numbers, and computes on them while they are encrypted | `encrypt`, `re_encrypt`, `add`, `subtract`, `multiply` |
| [`dealer.py`](../stv/dealer.py) | Makes the election key and splits it among the trustees | `deal`, `share_is_valid` |
| [`threshold.py`](../stv/threshold.py) | Lets enough trustees decrypt together, each proving they were honest | `make_share`, `verify_share`, `decrypt` |
| [`fiat_shamir.py`](../stv/fiat_shamir.py) | Turns data into fixed bytes and hashes it into a proof's challenge | `canonical_json`, `challenge` |
| [`mixnet.py`](../stv/mixnet.py) | Shuffles encrypted items and proves nothing was changed | `shuffle`, `verify_shuffle`, `route` |
| [`signing.py`](../stv/signing.py) | Signs data and checks signatures | `sign`, `signature_is_valid` |
| [`board.py`](../stv/board.py) | The public, append-only list of signed entries | `Board.post`, `Board.append`, `make_receipt` |
| [`booth.py`](../stv/booth.py) | Encrypts a ranking and signs it as `cast` or `spoil`. Also the checks anyone can run on a ballot. Never knows the voter | `Booth.print_ballot`, `Booth.cast`, `Booth.spoil`, `check_cast_ballot`, `check_spoiled_ballot` |
| [`desk.py`](../stv/desk.py) | Checks voters in, accepts their ballots and posts them. Never sees the ranking of a cast ballot | `Desk.check_in`, `Desk.cast`, `Desk.post_batch`, `Desk.close` |
| [`tally.py`](../stv/tally.py) | Runs the STV rounds on encrypted ballots, with the trustees, and posts every step | `Tally.run`, `Trustee`, `accepted_ballots`, `decide` |
| `verifier.py` *(planned)* | Rechecks the whole election from the board. Never imports `tally.py`, and is written by the other team member | |
| `simulation.py` *(planned)* | Plays every party in turn, with made-up voters | |

Outside the package:

| Path | Job |
| --- | --- |
| [`schemas/`](../schemas/) | The exact format of board entries and test elections. The board rejects anything else |
| [`test-elections/`](../test-elections/) | Elections with known results, which the encrypted tally must reproduce |
| [`tools/test_elections.py`](../tools/test_elections.py) | A plain, unencrypted STV counter that makes those results |
| [`tests/`](../tests/) | One test file per part |

## The main pieces of data

| Data | What it is | Secret? |
| --- | --- | --- |
| `PublicKey` | The number `N`. Anyone can encrypt with it | No |
| `ElectionKey` | `PublicKey`, the threshold, and the values used to check trustees | No |
| `KeyShare` | One trustee's part of the key. Never printed or posted | **Yes** |
| Ciphertext | One big number, holding one encrypted value | No |
| Randomness `r` | The random number used to encrypt. It can prove a vote, so it is thrown away | **Yes** |
| `DecryptionShare` | One trustee's part of a decryption, with its proof | No |
| `SwitchProof` | The proof for one switch of a shuffle | No |
| Board entry | `seq`, `prev_hash`, `type`, `author`, `body`, `signature` | No |

## One election, in code

| Step | Who | Code | Entry on the board |
| --- | --- | --- | --- |
| 1. Announce the election | Authority | `Board.post` | `election_setup` |
| 2. Make and split the key | Dealer | `deal` | `key_setup` |
| 3. Vote | Booth, then desk | `Booth`, then `Desk` | `ballot_batch`, `spoiled_batch` |
| 4. Close the poll | Authority | `Board.post` | `station_totals`, `eligibility_ruling` |
| 5. Shuffle the ballots | Trustees | `Tally.run`, using `shuffle` | `tally_shuffle` |
| 6. Count each round | Trustees | `Tally.run`, using `shuffle` and `make_share` | `tally_shuffle`, `tally_decryption`, `round_result` |
| 7. Announce the winners | Authority | `Tally.run` | `final_result` |
| 8. Check everything | Anyone | `verifier.py` *(planned)* | |

## Try it

This works today. It adds up three encrypted votes without opening any of them. The key is tiny, so
it is fast but not secure.

```python
from stv.dealer import deal
from stv.threshold import decrypt, make_share

key, key_shares = deal(modulus_bits=256, trustees=5, threshold=3)
pk = key.public_key

votes = [pk.encrypt(vote, pk.random_unit()) for vote in (1, 0, 1)]
total = pk.add(votes)  # still encrypted

# Trustees 1, 3 and 5 each post a share, with a proof. No single one can decrypt.
shares = [make_share(key, key_shares[i], total, "demo", "tally/1") for i in (0, 2, 4)]
print(decrypt(key, total, shares, "demo", "tally/1"))  # 2
```

## Rules the code follows

- **Nothing in `stv/` prints or asks for input,** so the UI can call it directly, and no secret ends
  up in a log.
- **No fixed sizes.** The number of voters, candidates, seats and trustees comes from
  `election_setup`.
- **Check everything that comes from outside.** `verify_share` returns `False` for a bad share, and
  the board raises `BoardError` for a bad entry. Neither is ever ignored.
- **Secret random numbers come from Python's `secrets`,** never from `random`.
- **Each crypto step names its section in `crypto.md`,** so the code and the math can be read side by
  side.

## Tests

```
python -m pytest
```

264 tests, in about a minute, because they use small keys. The encrypted count takes most of it, and
must match the known result of test elections 01–08 exactly. They check that the parts work, and that
cheating is caught: forged shares, two dishonest trustees, votes changed
during a shuffle, booths that encrypt the wrong ranking, voters who cast a challenged or home-made
ballot, reused proofs, and edited board files.

Full-size keys are much slower: we expect 3 to 5 hours on all cores for the 200-voter demo
([`crypto.md`](crypto.md), section 9).
