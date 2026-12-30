# Final architecture (high level)

Approved by the professor, December 2026. The formulas are in [`crypto.md`](crypto.md), the
counting rules in [`stv-rules.md`](stv-rules.md) and the data formats in
[`bulletin-board.md`](bulletin-board.md).

An in-person STV election, counted with Shuffle-Sum so that no single ranking is ever
decrypted. The goals: **secret** (nobody learns a vote), **coercion-resistant** (a voter can't
prove their vote) and **verifiable** (anyone can check the result from the public board).

```mermaid
flowchart LR
  D[Dealer] -->|key shares| T[Trustees, 3 of 5]
  D -->|public key| B[(Bulletin board)]
  V[Booth] -->|voter carries the receipt| K[Desk]
  V -->|spoiled ballots, after close| B
  K -->|ballot + pseudonym| B
  A[Election authority] -->|setup, eligibility ruling| B
  T <-->|mixes, decryptions, proofs| B
  B --> R[Verifier]
```

## Components

| Part | Job |
| --- | --- |
| Desk | Checks ID and the poll book, watches the voter scan, takes provisional ballots |
| Booth | Takes the ranking on a screen, encrypts it, prints and signs the encrypted ballot |
| Bulletin board | Public, append-only, signed and hash-chained; the only shared channel |
| Election authority | Posts the setup, the check-in totals and the eligibility ruling |
| Dealer | Makes the key once, deals 5 shares, deletes the key |
| Trustees | Mix and decrypt, with a proof for every step; any 3 can decrypt, any 2 learn nothing |
| Tally engine | Runs the STV rounds on encrypted ballots (Shuffle-Sum) |
| Verifier | Rechecks everything from the board; shares no code with the tally engine |

## One vote

1. **Check in** at the desk.
2. **Rank** every candidate on the booth's screen.
3. **Print.** The booth encrypts the ranking and prints it: a QR code and a fingerprint.
4. **Cast or challenge.** Only now does the booth sign the printout, as `cast` or `spoil`. On a
   challenge it also prints the ranking and randomness, and the voter starts again.
5. **Scan** at the desk. The board accepts only ballots signed `cast`, and posts each with the
   voter's pseudonym.
6. **Check online** that the fingerprint is on the board.

## From ballots to result

1. **Eligibility.** Challenges and provisional ballots are settled; excluded ballots drop out.
2. **Mix across voters.** Each trustee shuffles all ballots, cutting the link to pseudonyms.
3. **Convert.** Each ballot becomes candidate-order (Protocol 4). This also shows that it names
   every candidate exactly once; invalid ballots are dropped.
4. **Count.** Each STV round decrypts only the tallies. Every other decryption follows a shuffle
   and shows a random order.

## Which crypto does what

| Tool | Why we need it |
| --- | --- |
| Threshold Paillier | Adds encrypted votes, and decrypts large tallies directly; no one person holds the key |
| Abe's mixnet | Hides an order; one honest trustee is enough |
| Zero-knowledge proofs (Fiat–Shamir) | Show that every mix and decryption was done correctly |
| Benaloh challenge | Lets a voter check that the booth encrypted the right ranking |
| Signatures and a hash chain | Show who posted what, and that nothing was changed |

## Known limitations

- The booth sees the vote. In real life it is isolated, has good randomness, can't identify the
  voter and stores nothing.
- 3 colluding trustees could decrypt a named voter's ballot. They still can't fake the result.
- The dealer briefly holds the whole key. Distributed key generation is a stretch goal.
- Ties always go against the smallest candidate index.
- Chain voting is stopped only by procedure: the committee sees each voter cast one ballot, and the
  desk lists anyone who checked in but didn't cast.
- A challenged ranking becomes public, and the station sees it first. Voters should challenge with a
  ranking that isn't their real one.
