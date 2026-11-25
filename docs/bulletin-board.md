# Bulletin board data formats

The bulletin board is a public, append-only list of signed entries. Everything the verifier
needs is on it, and nothing on it may reveal a single voter's ranking. The JSON Schema for one
entry is [`schemas/board-entry.schema.json`](../schemas/board-entry.schema.json).

Status: draft. Primitive choices marked **[proposal]** are waiting on the language decision and
library choice.

## Encoding

- Entries are JSON. Hashes and signatures are computed over the **RFC 8785 canonical form**
  (JCS): UTF-8, keys sorted, no whitespace.
- No floating-point numbers anywhere. Indices, ranks, counts and tallies are JSON integers.
  Tallies stay under 2^40 (see [`stv-rules.md`](stv-rules.md)), well inside the exact integer
  range of every JSON parser.
- Group elements and scalars are lowercase hex strings.

| Type | Encoding |
| --- | --- |
| Curve **[proposal]** | NIST P-256 (secp256r1), prime order `q`, standard base point `g` |
| Point | SEC1 compressed, hex: `02` or `03` followed by 64 hex characters. The identity point is `00`. |
| Scalar | 64 hex characters, big-endian, reduced mod `q` |
| Ciphertext | `{"c1": point, "c2": point}`, exponential ElGamal: `c1 = g^r`, `c2 = g^m · h^r` (written multiplicatively, as in the paper) |
| Public-randomness encryption | `r = 0`, so `{"c1": "00", "c2": g^m}`. Anyone can check it, and the next shuffle re-randomizes it. |
| Hash | SHA-256, 64 hex characters |
| Signature **[proposal]** | Ed25519, hex |
| Share transport **[proposal]** | X25519 + HKDF-SHA256 + AES-256-GCM, as one hex blob |

## Entry envelope

| Field | Type | Meaning |
| --- | --- | --- |
| `seq` | integer | Position on the board, from 0 |
| `prev_hash` | hash | Hash of the previous entry; 64 zeros for entry 0 |
| `type` | string | One of the entry types below |
| `author` | string | `authority`, `booth` or `trustee-<index>` |
| `body` | object | Depends on `type` |
| `signature` | hex | Author's signature over the canonical form of every other field |

- An entry's hash is SHA-256 of the canonical form of the whole entry, signature included.
  The next entry's `prev_hash` is that hash, so changing any entry breaks the chain.
- Authors' public keys are in `election_setup`. The authority's own key is published before
  the election.
- **No timestamps.** Ballots arrive in numbered batches instead, so nothing ties a ballot to
  the time a voter checked in (rule 3).

## Entry types, in election order

| Type | Author | Body | Phase |
| --- | --- | --- | --- |
| `election_setup` | authority | `election_id`, `candidates`, `seats`, `transfer_denominator`, `threshold`, `trustees` (index, signing key, encryption key), `booth_sign_pk`, `board_sign_pk`, `printer_enc_pk`, `curve`, `hash`, `signature_scheme` | Setup |
| `dkg_commitments` | trustee | `trustee`, `commitments` (A_i0 … A_i(k−1)) | Key generation |
| `dkg_shares` | trustee | `trustee`, `encrypted_shares` (one per other trustee) | Key generation |
| `dkg_complaint` | trustee | `trustee`, `against` | Key generation |
| `dkg_complaint_answer` | trustee | `trustee`, `to`, `share` (in the clear) | Key generation |
| `dkg_result` | authority | `qualified`, `public_key`, `verification_keys` (g^(s_j) per trustee) | Key generation |
| `form_batch` | authority | `forms`: each a `serial` and one ciphertext per position, encrypted with `r = 0` | Ballot forms |
| `form_shuffle` | trustee | `trustee`, `input` (seq of the previous form entry), `forms`, `proof` | Ballot forms |
| `form_audit` | trustee | `trustee`, `serial`, decryption `shares` with proofs | Ballot forms and polling |
| `ballot_batch` | booth | `station`, `batch`, `ballots`: each a `serial` and its `ranks` | Polling |
| `station_totals` | authority | per station: `check_ins`, `tokens_used` | Close of poll |
| `tally_shuffle` | trustee | `trustee`, `step` (paper protocol step, e.g. `P4.1`), `round`, `input`, `ballots` (tables), `proof` | Tally |
| `tally_decryption` | trustee | `trustee`, `step`, `round`, `input`, decryption `shares` with proofs | Tally |
| `round_result` | authority | `round`, `scale`, `quota_scaled`, `tallies`, `elected`, `eliminated`, `transfers` | Tally |
| `final_result` | authority | `elected`, `filled` | Tally |

Notes:

- **Public steps are not posted.** Anyone can recompute them from earlier entries: reordering
  a form by rank, encrypting with `r = 0`, homomorphic sums and reweighting by `a_c` and `D`.
  Every shuffle and every decryption is posted, with its proof.
- `dkg_result` and `round_result` are conveniences. The verifier recomputes them and checks
  they match.
- **Printing a form needs its candidate order.** The trustees send their decryption shares
  for each printed form straight to the printer, encrypted to `printer_enc_pk`. These shares
  never go on the board, except for audited forms (`form_audit`).
- The board gives the voter a **receipt** for every cast ballot: `election_id`, `serial`,
  `ranks` and the hash of the `ballot_batch` entry, signed with `board_sign_pk`. The receipt is
  handed to the voter, not posted.
- **Ballot tables** follow the paper's Tables I–IV. Each table has a `candidate` row and a
  `preference` row, and optional `weight`, `weights` and `eliminated` rows. A cell in a row is
  either a public integer or a ciphertext.

## Proofs

**Fiat–Shamir challenge:** `e = SHA-256(JCS({election_id, type, step, statement, commitments}))`,
read as a big-endian integer mod `q`. The statement must include every public input
(ciphertexts and keys). Leaving any of it out ("weak Fiat–Shamir") lets proofs be forged.

**Chaum–Pedersen** proves `log_g(h_j) = log_{c1}(d_j)` for a decryption share `d_j`:

- The prover picks a random `w` and posts `a = g^w`, `b = c1^w` and `z = w + e·s_j mod q`.
- The verifier checks `g^z = a · h_j^e` and `c1^z = b · d_j^e`.
- Encoding: `{"a": point, "b": point, "z": scalar}`.

**Proof of shuffle:** `{"scheme": string, "data": object}` until we choose the proof
(see "Other crypto building blocks" in the design doc).

## What the verifier checks

1. The hash chain and every signature.
2. Key generation: every share against its commitments, every complaint answered, and the
   public key equal to the product of `A_i0` over the qualified trustees.
3. Every proof of shuffle and every Chaum–Pedersen proof.
4. Every public step, recomputed.
5. Every cast ballot: its serial is a final, unaudited form, used once, and its ranks are a
   permutation of `1..m`.
6. Every round result, against [`stv-rules.md`](stv-rules.md).
7. Per station: ballots on the board = `tokens_used` = `check_ins`.
