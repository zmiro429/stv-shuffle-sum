# STV counting rules

These are the exact counting rules for the project. The tally engine (on encrypted ballots),
the plaintext reference counter and the verifier must all follow this text, step for step.

They follow the Shuffle-Sum paper (Benaloh, Moran, Naish, Ramchen, Teague, 2009,
https://talmoran.net/papers/BMNRT09-shuffle-sum.pdf), Sections I and II-A–B and Protocol 1a.
Where the paper leaves a choice open, or where we differ from it, the rule is marked
**[choice]**. Those are listed together at the end; the professor accepted all four on
2026-11-30.

## Inputs

- Candidates `1..m`, identified by index.
- `s` seats.
- Ballots: each ballot is a ranking of candidate indices, most preferred first.
- `D`, the transfer-value denominator (a positive integer, 1000 in the test elections).

## Algorithm

All arithmetic is on integers. There are no fractions or floating-point numbers anywhere.

1. **Validate.** A ballot is valid only if it is a permutation of `1..m`: every candidate
   exactly once. Invalid ballots are rejected and not counted. `V` = number of valid ballots.
2. **Set up.**
   - Quota `q = floor(V / (s + 1)) + 1` (Droop).
   - Every ballot gets weight `w = 1`.
   - Scale `S = 1`. Tallies and the quota are compared in units of `1/S`.
   - `continuing` = all candidates, `elected` = empty list.
3. **Count rounds.** Repeat while `len(elected) < s` and `len(continuing) > s − len(elected)`:
   1. **Tally.** For each continuing candidate `c`, `t_c` = sum of `w` over the ballots whose
      highest-ranked continuing candidate is `c`.
   2. **Elect.** `E` = continuing candidates with `t_c ≥ q·S` **[choice]**.
   3. If `E` is not empty:
      - Append `E` to `elected` in ascending index order, and remove it from `continuing`.
      - If `len(elected) = s`, stop counting. No transfer is computed **[choice]**.
      - Otherwise, for each `c` in `E`, the transfer value is `a_c / D`, with
        `a_c = floor(D · (t_c − q·S) / t_c)` **[choice]**.
      - Reweight. A ballot whose highest-ranked continuing candidate (before removal) was
        `c` in `E` gets `w ← w · a_c`. Every other ballot gets `w ← w · D`.
      - `S ← S · D`.
   4. If `E` is empty, **eliminate** the continuing candidate with the lowest `t_c`. If
      several are tied for lowest, eliminate the one with the **smallest index**
      **[choice]**. Its ballots move on at full weight, so no reweighting and `S` is unchanged.
4. **Fill.** If `len(elected) < s`, append all remaining continuing candidates, in ascending
   index order.

Notes:

- With complete rankings, every ballot always has a continuing candidate, so there are no
  exhausted ballots.
- A ballot can end up with weight 0 (when `t_c = q·S` exactly, `a_c = 0`). It stays in the
  count with weight 0.
- Rounding down loses some weight at every transfer, so a candidate can end a round just
  under the quota (see test election 03).

## What each round publishes

For every round:

- the round number, `S` and `q·S`;
- `t_c` for every continuing candidate;
- who was elected or eliminated;
- for an election with a transfer: each `a_c` (with `D` from the setup).

The final result is the `elected` list.

## Size limit

`S` is multiplied by `D` once per round with a transfer, and there are at most `s − 1` such
rounds, so the largest tally is at most `V · D^(s − 1)`. Ballots are encrypted with threshold
Paillier (2048-bit `N`), whose plaintexts go up to `N`, so decryption is direct. Tallies must stay
below `N / 2`, the margin the paper's range proofs need. With `D` = 1,000 and a million voters
that allows about 200 seats, so any realistic election fits. The election setup must check
`V · D^(s − 1) < N / 2`, with `V` the number of registered voters.

## Our choices (accepted by the professor, 2026-11-30)

1. **Stop when the seats are filled.** Protocol 1a loops while the number of remaining
   candidates is greater than the number of open seats. Taken literally, that keeps
   eliminating, and publishing tallies, after the last seat is filled. We stop instead,
   because the extra rounds only reveal more information.
2. **Elected means `t_c ≥ q·S`.** The paper's text says a candidate who "reached the quota" is
   elected, but Protocol 1a says "greater than q". With a Droop quota, "reached" is the
   standard reading.
3. **One fixed denominator `D`, rounded down.** The paper leaves the approximation `a/d` as a
   parameter and recommends rounding down. A fixed `D` makes the common denominator `d′`
   always `D`.
4. **Ties go against the smallest index.** The paper breaks ties "deterministically, based on
   candidates' index number" without saying which way. The professor noted that this would be
   a problem in a real election (an index rule always favors the same candidates), so the
   report lists it as a limitation.
