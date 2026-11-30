# Bulletin board data formats

The bulletin board is a public, append-only list of signed entries. Everything the verifier
needs is on it, and nothing on it may reveal a single voter's ranking. The JSON Schema for one
entry is [`schemas/board-entry.schema.json`](../schemas/board-entry.schema.json).

Status: draft, updated 2026-11-30 for threshold Damgård–Jurik encryption, Abe's mixnet and
casting at the desk. Choices marked **[proposal]** are waiting on the library choice (the
implementation is in Python).

## Encoding

- Entries are JSON. Hashes and signatures are computed over the **RFC 8785 canonical form**
  (JCS): UTF-8, keys sorted, no whitespace.
- No floating-point numbers anywhere. Indices, ranks, counts and tallies are JSON integers.
  With `D` = 1000, tallies stay below 2^53 (exact in every JSON parser) for up to 5 seats and
  9,000 voters.
- Big integers (the modulus, ciphertexts, decryption shares, proof values) are lowercase hex
  strings without leading zeros.

| Type | Encoding |
| --- | --- |
| Encryption **[proposal: sizes]** | Threshold Damgård–Jurik with a 2048-bit `N` and `s` = 1 (Paillier) |
| Ciphertext | Hex integer mod `N^(s+1)`: `E(m; r) = (1 + N)^m · r^(N^s)` |
| Public-randomness encryption | `r = 1`, so `E(m) = (1 + N)^m mod N^(s+1)`. Anyone can check it, and the next shuffle re-randomizes it. |
| Hash | SHA-256, 64 hex characters |
| Signature **[proposal]** | Ed25519, hex |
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
- Authors' public keys are in `election_setup`. The authority's own key is published before
  the election.
- **No timestamps.** Ballots arrive in numbered batches instead, so nothing ties a ballot to
  the moment a voter cast it (rule 3).

## Entry types, in election order

| Type | Author | Body | Phase |
| --- | --- | --- | --- |
| `election_setup` | authority | `election_id`, `candidates`, `seats`, `transfer_denominator`, `threshold`, `trustees` (index, signing key, encryption key), `dealer_sign_pk`, `station_sign_pk`, `board_sign_pk`, `printer_enc_pk`, `encryption`, `s`, `modulus_bits`, `hash`, `signature_scheme` | Setup |
| `key_setup` | dealer | `modulus` N, `s`, `threshold`, `verification_base` v, `verification_keys` (v_i per trustee), `encrypted_shares` (one per trustee) | Key setup |
| `form_batch` | authority | `forms`: each a `serial` and one ciphertext per position, encrypted with `r = 1` | Ballot forms |
| `form_shuffle` | trustee | `trustee`, `input` (seq of the previous form entry), `forms`, `proof` (an Abe network over each form's positions) | Ballot forms |
| `form_audit` | trustee | `trustee`, `serial`, decryption `shares` with proofs | Ballot forms and polling |
| `ballot_batch` | station | `station`, `batch`, `ballots`: each a `serial` and its `ranks` | Polling |
| `station_totals` | authority | per station: `check_ins` | Close of poll |
| `tally_shuffle` | trustee | `trustee`, `step` (`mix-voters`, or a paper protocol step such as `P4.1`), `round`, `input`, `ballots` (tables), `proof` | Tally |
| `tally_decryption` | trustee | `trustee`, `step`, `round`, `input`, decryption `shares` with proofs | Tally |
| `round_result` | authority | `round`, `scale`, `quota_scaled`, `tallies`, `elected`, `eliminated`, `transfers` | Tally |
| `final_result` | authority | `elected`, `filled` | Tally |

Notes:

- **Public steps are not posted.** Anyone can recompute them from earlier entries: reordering
  a form by rank, encrypting with `r = 1`, homomorphic sums and reweighting by `a_c` and `D`.
  Every shuffle and every decryption is posted, with its proof.
- **Key setup.** Threshold Damgård–Jurik needs an RSA modulus nobody can factor, so a dealer
  creates the key, posts `key_setup` once and deletes `p`, `q` and `d`. Each trustee checks
  its share against its verification key before the election. If the professor asks for
  distributed RSA key generation instead, `key_setup` is replaced by entries for that protocol.
- **Casting at the desk.** There is no booth token. The voter casts in front of the check-in
  desk, and the station's scanner posts ballots in numbered batches with no identity attached.
  The desk must not record serials.
- **The mix across voters** is a `tally_shuffle` with step `mix-voters`. Each trustee in turn
  runs one Abe network over all preference-order ballots before Protocol 4, so ballots can no
  longer be linked to the serials the desk saw.
- `round_result` is a convenience. The verifier recomputes it and checks it matches.
- **Printing a form needs its candidate order.** The trustees send their decryption shares
  for each printed form straight to the printer, encrypted to `printer_enc_pk`. These shares
  never go on the board, except for audited forms (`form_audit`).
- The board gives the voter a **receipt** for every cast ballot: `election_id`, `serial`,
  `ranks` and the hash of the `ballot_batch` entry, signed with `board_sign_pk`. The receipt is
  handed to the voter, not posted.
- **Ballot tables** follow the paper's Tables I–IV. Each table has a `candidate` row and a
  `preference` row, and optional `weight`, `weights` and `eliminated` rows. A cell in a row is
  either a public integer (JSON number) or a ciphertext (hex string).

## Proofs

**Fiat–Shamir challenge:** `e = SHA-256(JCS({election_id, type, step, statement, commitments}))`,
read as a big-endian integer. The statement must include every public input (ciphertexts and
keys). Leaving any of it out ("weak Fiat–Shamir") lets proofs be forged. Because the group
order is unknown, responses are unreduced integers.

**Decryption share** (Damgård–Jurik, after Shoup). Trustee `i` posts `c_i = c^(2Δ s_i)` with
`Δ = n!`, and proves `log_(c^4)(c_i^2) = log_v(v_i)`:

- The prover picks a random `r` (the bit length of `N^(s+1)` plus 512 bits) and posts
  `a = (c^4)^r`, `b = v^r` and `z = r + e · Δ · s_i`.
- The verifier checks `(c^4)^z = a · (c_i^2)^e` and `v^z = b · v_i^e`.
- Encoding: `{"a": bigint, "b": bigint, "z": bigint}`.

**Abe switch proof.** Each 2 × 2 switch with inputs `(x0, x1)` and outputs `(y0, y1)` proves
that either `y0/x0` and `y1/x1`, or `y0/x1` and `y1/x0`, are both `N^s`-th powers (re-encryptions).
For tuples, the ratios are taken element by element and the proof covers every element.
Encoding: `{"scheme": "abe-permutation-network", "data": object}`. The data format is fixed
when the mixnet is built.

## What the verifier checks

1. The hash chain and every signature.
2. `key_setup`: signed by the dealer, with one verification key per trustee.
3. Every switch proof in every mix, and every decryption-share proof.
4. Every public step, recomputed.
5. Every cast ballot: its serial is a final, unaudited form, used once, and its ranks are a
   permutation of `1..m`.
6. Every round result, against [`stv-rules.md`](stv-rules.md).
7. Per station: ballots on the board = `check_ins`.
