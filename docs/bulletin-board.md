# Bulletin board data formats

The bulletin board is a public, append-only list of signed entries. Everything the verifier
needs is on it, and nothing on it may reveal a single voter's ranking. The JSON Schema for one
entry is [`schemas/board-entry.schema.json`](../schemas/board-entry.schema.json).

Status: the board itself is built (`stv/board.py`, `stv/signing.py`). The choice marked **[proposal]** is not built yet.

## Encoding

- Entries are JSON. Hashes and signatures are computed over the **RFC 8785 canonical form**
  (JCS): UTF-8, keys sorted, no whitespace.
- No floating-point numbers anywhere. Indices, ranks and counts are JSON integers.
- Big integers are lowercase hex strings without leading zeros: the modulus, ciphertexts,
  decryption shares, proof values, and each round's tallies, `scale` and `quota_scaled`. Tallies
  grow by a factor of `D` with every transfer round, so with many seats they pass 2^53, the
  largest integer every JSON parser reads exactly.

| Type | Encoding |
| --- | --- |
| Encryption | Threshold Paillier with a 2048-bit `N` |
| Ciphertext | Hex integer mod `N²`: `E(m; r) = (1 + N)^m · r^N` |
| Public-randomness encryption | `r = 1`, so `E(m) = (1 + N)^m mod N²`. Anyone can check it, and the next shuffle re-randomizes it. |
| Hash | SHA-256, 64 hex characters |
| Ballot fingerprint | SHA-256 of the canonical form of the ballot's ciphertext list; printed on the receipt |
| Signature | Ed25519, hex (Python's `cryptography` library) |
| Share transport **[proposal]** | X25519 + HKDF-SHA256 + AES-256-GCM, as one hex blob |

## Entry envelope

| Field | Type | Meaning |
| --- | --- | --- |
| `seq` | integer | Position on the board, from 0 |
| `prev_hash` | hash | Hash of the previous entry; 64 zeros for entry 0 |
| `type` | string | One of the entry types below |
| `author` | string | `authority`, `dealer`, `station` or `trustee-<index>` |
| `body` | object | Depends on `type` |
| `signature` | hex | Author's signature over the canonical form of every other field |

- An entry's hash is SHA-256 of the canonical form of the whole entry, signature included.
  The next entry's `prev_hash` is that hash, so changing any entry breaks the chain.
  Dropping the newest entries does not, so observers also compare the board's **head**: the hash of
  its newest entry.
- Authors' public keys are in `election_setup`. The authority's own key is published before
  the election.
- Entries carry no timestamps; the order on the board is the record. Ballots arrive in
  numbered batches, each ballot with the voter's pseudonym (rule 3).

## What the board checks

The board refuses an entry unless:

- it matches the JSON Schema, and none of its strings contains a newline;
- `seq` and `prev_hash` continue the chain;
- the signature is the author's, and a trustee posts only as itself;
- the first entry is `election_setup`, with candidates and trustees numbered 1, 2, 3, … and a
  threshold no higher than the number of trustees;
- it isn't a second `election_setup`, `key_setup`, `station_totals`, `eligibility_ruling` or
  `final_result`.

A board file holds one canonical entry per line, and everything is checked again when it is loaded.
The board does not check what entries mean. Ballots, proofs and tallies are checked by the parts that
use them, and by the verifier.

## Entry types, in election order

| Type | Author | Body | Phase |
| --- | --- | --- | --- |
| `election_setup` | authority | `election_id`, `candidates`, `seats`, `transfer_denominator`, `threshold`, `trustees` (index, signing key, encryption key), `dealer_sign_pk`, `station_sign_pk`, `board_sign_pk`, `booths` (id and signing key), `encryption`, `modulus_bits`, `hash`, `signature_scheme` | Setup |
| `key_setup` | dealer | `modulus` N, `threshold`, `verification_base` v, `verification_keys` (v_i per trustee), `encrypted_shares` (one per trustee) | Key setup |
| `ballot_batch` | station | `station`, `batch`, `ballots`: each the `voter` pseudonym, a `provisional` flag, the encrypted `ballot` (one ciphertext per rank), the `booth` and its `booth_signature` | Polling |
| `spoiled_batch` | station | `station`, `ballots`: each a challenged `ballot`, its `ranking`, the `randomness` for each ciphertext, the `booth` and its `booth_signature` | Close of poll |
| `station_totals` | authority | per station: `check_ins` | Close of poll |
| `eligibility_ruling` | authority | `excluded`: each a `voter` pseudonym and a `reason` | Before the tally |
| `tally_shuffle` | trustee | `trustee`, `step`, `round`, `shuffled` (the lists after shuffling), `proof` | Tally |
| `tally_decryption` | trustee | `trustee`, `step`, `round`, decryption `shares` with proofs, one per ciphertext in order | Tally |
| `round_result` | authority | `round`, `scale`, `quota_scaled`, `tallies`, `elected`, `eliminated`, `transfers` | Tally |
| `final_result` | authority | `elected`, `filled` | Tally |

Notes:

- **Public steps are not posted.** Anyone can recompute them from earlier entries: encrypting
  with `r = 1`, homomorphic sums and reweighting by `a_c` and `D`.
  Every shuffle and every decryption is posted, with its proof.
- **Key setup.** Threshold Paillier needs an RSA modulus nobody can factor, so a dealer
  creates the key, posts `key_setup` once and deletes `p`, `q` and `d`. Each trustee checks
  its share against its verification key before the election. Distributed RSA key generation
  is a stretch goal; it would replace `key_setup` with entries for that protocol.
- **The booth encrypts.** The voter ranks on a screen, and the booth encrypts the candidate
  at each rank with fresh randomness: a preference-order ballot (Table II), weight `E(1)`. It
  prints the ciphertexts as a QR code with the ballot's fingerprint. That printout is the
  receipt. A ballot takes 512 bytes per candidate and one QR code holds at most 2,953, so the
  booth prints one QR code for every 5 candidates.
- **Booth signature.** After the voter chooses, the booth signs the canonical form of
  `{election_id, booth, action, fingerprint}`, with `action` = `cast` or `spoil`. The board
  accepts a ballot for casting only with a valid `cast` signature. This stops ballots encrypted
  outside the booth, and stops a voter from casting a ballot they already challenged.
- **Benaloh challenge.** Before casting, the voter may challenge the printed ballot. The booth
  then prints its ranking and randomness for the voter and sends it to the station, which posts
  all challenged ballots in one `spoiled_batch` after the poll closes, with no identity. They are
  sorted by fingerprint, so their order doesn't show who made them. A challenged ranking still
  becomes public, so a voter who wants to keep theirs private should challenge with another one.
  Anyone can re-encrypt the ranking with the randomness and compare. A spoiled ballot can never
  be cast.
- **Casting at the desk.** There is no booth token. The voter casts in front of the check-in
  desk, and the station's scanner posts each ballot with the voter's pseudonym (their poll-book
  number). The receipt is an encrypted vote, so this link reveals nothing by itself.
- **Eligibility challenges.** After the poll closes, anyone may challenge the voter posted with
  a ballot, and the authority rules on provisional ballots. `eligibility_ruling` lists the
  voters whose ballots are left out of the count. It must come before the first
  `tally_shuffle`, and every other cast ballot enters the mix across voters.
- **The mix across voters** is a `tally_shuffle` with step `mix-voters`. Each trustee in turn
  runs one Abe network over all cast ballots before Protocol 4, so ballots can no longer be
  linked to the voters posted with them.
- `round_result` is a convenience. The verifier recomputes it and checks it matches.
- The board gives the voter a **receipt code** for every cast ballot: `election_id`, the
  ballot's fingerprint and the hash of the `ballot_batch` entry, signed with `board_sign_pk`.
  It is handed to the voter, not posted.

### The steps of the count

Everything the trustees post, in order. "List" means one shuffled list per ballot, holding that
ballot's columns, except in the first step. The formulas are in [`crypto.md`](crypto.md), section 8.

| `round` | `step` | Entry | What it holds |
| --- | --- | --- | --- |
| 0 | `mix-voters` | shuffle | One list of all accepted ballots, in board order. Each item is a ballot |
| 0 | `P4.1` | shuffle | Columns `(candidate, rank)` |
| 0 | `P4.2` | decryption | Every candidate. A ballot without exactly `1..m` is dropped |
| r | `P2.2` | shuffle | Columns `(candidate, rank)`, with the candidates in ascending order |
| r | `P2.3` | decryption | Every rank |
| r | `P2.7` | shuffle | Columns `(candidate, weight)`, sorted by rank |
| r | `P2.8` | decryption | Every candidate |
| r | `P1b.5` | decryption | One total per continuing candidate, in ascending order |
| r | | `round_result` | Posted by the authority |
| r | `P3.3` | shuffle | Columns `(candidate, rank, tag)`, with the candidates in ascending order |
| r | `P3.4` | decryption | Every rank |
| r | `P4.1` | shuffle | Columns `(candidate, new rank)`, sorted by old rank |
| r | `P4.2` | decryption | Every candidate |

- **Input:** the first trustee of a shuffle step starts from values anyone can compute, encrypted with
  `r = 1` where they are public. Each next trustee starts from the last valid shuffle of that step.
- **Bad entries are ignored:** a shuffle or share that doesn't check out counts as if it were never
  posted. A shuffle step needs valid shuffles by at least `threshold` trustees, so that at least one
  is honest. A ciphertext needs `threshold` valid shares.
- **Proof names:** the `step` in a proof's hash is `<step>/round-<round>/<i>`, where `i` is the
  position of the list or ciphertext in the entry, from 0. The `type` is the entry's type.
- **The last removal is skipped** when the count is over.
- **A bad cast ballot stops the count** (wrong signature, copied, challenged, or a second one by the
  same voter) unless the authority excluded that voter. So it never disappears silently.

## Proofs

**Fiat–Shamir challenge:** `e = SHA-256(JCS({election_id, type, step, statement, commitments}))`,
read as a big-endian integer. The statement must include every public input (ciphertexts and
keys). Leaving any of it out ("weak Fiat–Shamir") lets proofs be forged. Because the group
order is unknown, responses are unreduced integers.

**Decryption share** (threshold Paillier, after Shoup). Trustee `i` posts `c_i = c^(2Δ s_i)` with
`Δ = n!`, and proves `log_(c^4)(c_i^2) = log_v(v_i)`:

- The prover picks a random `r` (the bit length of `N²` plus 512 bits) and posts
  `a = (c^4)^r`, `b = v^r` and `z = r + e · Δ · s_i`.
- The verifier checks `(c^4)^z = a · (c_i^2)^e` and `v^z = b · v_i^e`.
- Encoding: `{"a": bigint, "b": bigint, "z": bigint}`.

**Abe switch proof.** Each 2 × 2 switch with inputs `(x0, x1)` and outputs `(y0, y1)` proves
that either `y0/x0` and `y1/x1`, or `y0/x1` and `y1/x0`, are both `N`-th powers mod `N²`
(re-encryptions).
For tuples, the ratios are taken element by element and the proof covers every element.
Encoding: `{"scheme": "abe-permutation-network", "shuffles": [[switch, …], …]}`, with one list of
switches per shuffled list: one for the mix across voters, or one per ballot when each ballot's
columns are shuffled. The switches come in the order of `route` in `stv/mixnet.py`, which depends
only on the length of the list. One switch is
`{"outputs": [y0, y1], "challenges": [e_pass, e_swap], "answers": [z_pass, z_swap]}`, where
`y0`, `y1`, `z_pass` and `z_swap` are lists of bigints. The verifier recomputes the commitments
([`crypto.md`](crypto.md), section 5).

## What the verifier checks

1. The hash chain and every signature.
2. `key_setup`: signed by the dealer, with one verification key per trustee.
3. Every switch proof in every mix, and every decryption-share proof.
4. Every public step, recomputed.
5. Every cast ballot: it has `m` ciphertexts and a valid booth signature for `cast`, its fingerprint matches no spoiled ballot and no
   other cast ballot, and its voter pseudonym appears on no other ballot.
6. Every spoiled ballot: it has a valid booth signature for `spoil`, its ranking is a permutation of `1..m`, and encrypting it with the
   posted randomness gives exactly the posted ciphertexts.
7. The first mix across voters takes exactly the cast ballots that `eligibility_ruling` did not
   exclude.
8. Every round result, against [`stv-rules.md`](stv-rules.md).
9. Per station: ballots on the board = `check_ins`.
