# STV with Shuffle-Sum

Verifiable, coercion-resistant STV (single transferable vote) voting, built on the
Shuffle-Sum protocol (Benaloh, Moran, Naish, Ramchen, Teague, 2009). Final project for the
Applied Cryptography Workshop.

**Status:** the design is final and approved. The crypto library, bulletin board,
mixnet, booth, desk and encrypted tally are written, in Python; the verifier, simulation and UI are
not.

## Layout

| Path | Contents |
| --- | --- |
| [`stv/`](stv/) | The implementation: Paillier, Fiat–Shamir, dealer key setup, threshold decryption, mixnet, signatures, bulletin board, booth, desk, encrypted tally |
| [`tests/`](tests/) | Tests for `stv/` |
| [`docs/architecture.md`](docs/architecture.md) | Final architecture, high level: components, one vote, the count |
| [`docs/software.md`](docs/software.md) | How the code is built: each file, how they connect, what is missing |
| [`docs/crypto.md`](docs/crypto.md) | Final architecture, low level: every formula and protocol step |
| [`docs/stv-rules.md`](docs/stv-rules.md) | Exact STV counting rules, with 4 choices the professor accepted |
| [`docs/bulletin-board.md`](docs/bulletin-board.md) | Bulletin board entry formats, encodings and proofs |
| [`schemas/`](schemas/) | JSON Schemas for board entries and test elections |
| [`test-elections/`](test-elections/) | 9 elections with expected results |
| [`tools/test_elections.py`](tools/test_elections.py) | Regenerates the test elections |
| [`CLAUDE.md`](CLAUDE.md) | Design summary for Claude Code sessions |

## Design

Start with [`docs/architecture.md`](docs/architecture.md), then
[`docs/software.md`](docs/software.md) for the code and [`docs/crypto.md`](docs/crypto.md) for the
math.

## Running the tests

Needs Python 3.10 or newer. From the repo folder:

```
pip install -e ".[dev]"
python -m pytest
```

The tests use small keys, so they take about a minute. Small keys are not secure.

## Regenerating the test elections

```
pip install jsonschema
python tools/test_elections.py
```

## Working agreements

- Every change goes through a pull request reviewed by the other team member. Code review is
  part of the grade.
- The tally engine and the verifier are written by different people.
- No code ever decrypts, logs or prints a single ballot's ranking, including debug output.
- Never commit key files, key shares or election runs. `.gitignore` blocks the usual names
  (`secrets/`, `runs/`, `*.key`, `*.pem`).

## Reference

- Shuffle-Sum paper: https://talmoran.net/papers/BMNRT09-shuffle-sum.pdf
