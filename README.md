# STV with Shuffle-Sum

Verifiable, coercion-resistant STV (single transferable vote) voting, built on the
Shuffle-Sum protocol (Benaloh, Moran, Naish, Ramchen, Teague, 2009). Final project for the
Applied Cryptography Workshop.

**Status:** design phase. The counting rules, bulletin board formats and test elections are
drafted. The implementation will be in Python, with a target of 31 December 2026.

## Layout

| Path | Contents |
| --- | --- |
| [`docs/stv-rules.md`](docs/stv-rules.md) | Exact STV counting rules, with 4 choices to confirm with the professor |
| [`docs/bulletin-board.md`](docs/bulletin-board.md) | Bulletin board entry formats, encodings and proofs (draft) |
| [`schemas/`](schemas/) | JSON Schemas for board entries and test elections |
| [`test-elections/`](test-elections/) | 9 elections with expected results |
| [`tools/test_elections.py`](tools/test_elections.py) | Regenerates the test elections |
| [`CLAUDE.md`](CLAUDE.md) | Design summary for Claude Code sessions |

## Design

The full design (threat model, components, procedures) is in the team's design doc, "STV
Voting System Architecture" (a private link; ask for access). `CLAUDE.md` has a summary.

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
