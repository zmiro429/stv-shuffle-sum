# STV with Shuffle-Sum

Verifiable, coercion-resistant STV (single transferable vote) voting, built on the
Shuffle-Sum protocol (Benaloh, Moran, Naish, Ramchen, Teague, 2009). Final project for the
Applied Cryptography Workshop.

**Status:** the design is final and approved; the implementation, in Python, starts now.

## Layout

| Path | Contents |
| --- | --- |
| [`docs/architecture.md`](docs/architecture.md) | Final architecture, high level: components, one vote, the count |
| [`docs/crypto.md`](docs/crypto.md) | Final architecture, low level: every formula and protocol step |
| [`docs/stv-rules.md`](docs/stv-rules.md) | Exact STV counting rules, with 4 choices the professor accepted |
| [`docs/bulletin-board.md`](docs/bulletin-board.md) | Bulletin board entry formats, encodings and proofs (draft) |
| [`schemas/`](schemas/) | JSON Schemas for board entries and test elections |
| [`test-elections/`](test-elections/) | 9 elections with expected results |
| [`tools/test_elections.py`](tools/test_elections.py) | Regenerates the test elections |
| [`CLAUDE.md`](CLAUDE.md) | Design summary for Claude Code sessions |

## Design

Start with [`docs/architecture.md`](docs/architecture.md), then
[`docs/crypto.md`](docs/crypto.md).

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
