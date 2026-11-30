# Test elections

Plaintext elections with the exact results that [`docs/stv-rules.md`](../docs/stv-rules.md)
must produce. The reference counter, the encrypted tally engine and the verifier must all
reproduce every `expected` block exactly: same rounds, same tallies, same transfers.

Don't edit these files by hand. Change `tools/test_elections.py`, then run:

```
pip install jsonschema
python tools/test_elections.py
```

| File | What it tests | Source |
| --- | --- | --- |
| `01-majority-first-round` | A first-round majority; counting stops once the seat is filled | hand-checked |
| `02-elimination-changes-winner` | An elimination moves votes and changes the winner | hand-checked |
| `03-surplus-rounding` | A surplus transfer and rounding down (a = 333 for 1/3); a candidate ends just under the quota | hand-checked |
| `04-tie-breaks` | Ties for the lowest tally, broken against the smallest index | hand-checked |
| `05-two-elected-same-round` | Two candidates elected in one round, each with its own transfer | hand-checked |
| `06-exact-quota-zero-transfer` | Exactly the quota, so the transfer value is 0 | hand-checked |
| `07-no-contest` | As many candidates as seats, so no rounds are counted | hand-checked |
| `08-invalid-ballots-rejected` | Repeated, missing and unknown candidates are rejected | hand-checked |
| `09-demo-200-voters` | The demo election's size: 200 random voters, 5 candidates, 2 seats | generated |

"Hand-checked" means the rounds and the winners were also worked out by hand, and the script
stops if it disagrees.

## Format

The full format is in [`schemas/test-election.schema.json`](../schemas/test-election.schema.json).

- `ballots` groups identical rankings with a `count`. Expand them before encrypting.
- Tallies and `quota_scaled` are in units of `1/scale`. `scale` is multiplied by
  `transfer_denominator` after every round with a transfer.
- `transfers[].a` is the numerator of the transfer value `a / transfer_denominator`.
  `exact` is the unrounded fraction, for reference only.
- `filled` lists candidates who got a seat at the end without reaching the quota.
