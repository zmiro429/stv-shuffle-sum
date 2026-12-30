# Final architecture (low level)

The exact cryptography behind [`architecture.md`](architecture.md). Protocol numbers refer to the
Shuffle-Sum paper. All ciphertext arithmetic is mod `N²`.

## 1. Notation

| Symbol | Meaning |
| --- | --- |
| `N = pq` | 2048-bit modulus, with safe primes `p = 2p′ + 1` and `q = 2q′ + 1` |
| `n = 5`, `k = 3` | Trustees and threshold; `Δ = n! = 120` |
| `m` | Candidates still in the count (5 at the start of the demo) |
| `D = 1000` | Transfer denominator; `S` is the current scale |
| `⊕`, `⊖`, `a ⊗ c` | Add or subtract plaintexts (multiply or divide ciphertexts); multiply a plaintext by a public `a` (`c^a`) |

## 2. Paillier

- **Encrypt:** `E(x; r) = (1 + N)^x · r^N`, with random `r` coprime to `N`.
- **Public encryption:** `E(x; 1) = (1 + N)^x`. Anyone can check it; the next shuffle hides it.
- **Re-encrypt:** `c · ρ^N`, with random `ρ`.
- Tallies must stay below `N / 2`.

## 3. Key setup (dealer)

1. Pick `d` with `d ≡ 0 mod p′q′` and `d ≡ 1 mod N`.
2. Pick a random polynomial `f` of degree `k − 1` over the integers mod `N·p′q′`, with
   `f(0) = d`. Trustee `i` gets `s_i = f(i)`.
3. Publish `N`, a random square `v`, and `v_i = v^(Δ s_i)`.
4. Delete `p`, `q`, `d` and `f`. Each trustee checks its `s_i` against `v_i`.

## 4. Threshold decryption

1. Trustee `i` posts `c_i = c^(2Δ s_i)` and a proof that `log_(c⁴)(c_i²) = log_v(v_i)`:
   - pick random `r`, 512 bits longer than `N²`; post `a = (c⁴)^r`, `b = v^r`,
     `z = r + e·Δ·s_i` (not reduced);
   - check `(c⁴)^z = a · (c_i²)^e` and `v^z = b · v_i^e`.
2. Any set `T` of 3 valid shares combines, with
   `λ_i = Δ · ∏_{j∈T, j≠i} j / (j − i)` (always an integer):
   `c′ = ∏_{i∈T} c_i^(2λ_i) = (1 + N)^(4Δ²x)`.
3. Then `x = ((c′ − 1) / N) · (4Δ²)⁻¹ mod N`.

## 5. Shuffle (Abe's permutation network)

Shuffles a list of tuples; each tuple moves as one unit.

1. The trustee picks a **uniformly random permutation**, then computes the switch settings that
   produce it. Random switch settings would give a biased permutation.
2. Each 2 × 2 switch re-encrypts its inputs `(x₀, x₁)` and passes or swaps them.
3. Each switch gets one OR proof: either `{y₀/x₀, y₁/x₁}` (pass) or `{y₀/x₁, y₁/x₀}` (swap) are
   all `N`-th powers. For tuples of width `t`, each branch covers `2t` ratios `u`.
   - **False branch:** pick `e_f` and every `z`, and set `a = z^N · u^(−e_f)`.
   - **True branch:** pick every `w` and set `a = w^N`.
   - `e` is the Fiat–Shamir hash and `e_t = e − e_f mod 2^256`. With `u = ρ^N`, answer
     `z = w · ρ^(e_t) mod N`.
   - **Post** both challenges and every `z`, but not the commitments `a`, to save space.
   - **Check:** recompute every `a = z^N · u^(−e_branch)`, hash them to get `e`, and check that the two
     challenges add up to `e mod 2^256`.
   - **Both challenges must be below `2^256`.** Otherwise a cheater could add multiples of `2^256`
     until a challenge also equals an earlier guess mod `N`, and prove anything.
4. All 5 trustees shuffle in turn. One honest trustee hides the order.

A network for any list length (Waksman style) needs `Σ_{i=2..len} ⌈log₂ i⌉` switches: 8 for 5
columns and 1,345 for 200 ballots. No padding is needed.

## 6. Fiat–Shamir

`e = SHA-256(JCS({election_id, type, step, statement, commitments}))`, as a 256-bit integer. The
statement holds every public input: `N`, all input and output ciphertexts, and the verification
keys. Leaving anything out can make proofs forgeable.

## 7. Booth

1. For ranking `(σ₁, …, σ_m)`, the ballot is `B = (E(σ₁; r₁), …, E(σ_m; r_m))`: preference order
   (Table II), with public weight `E(1; 1)`. The fingerprint is `SHA-256(JCS(B))`.
2. The booth prints `B` and the fingerprint **before** asking "cast or challenge?".
3. It then signs `{election_id, booth, action, fingerprint}` with Ed25519:
   - `action = "cast"`: it wipes the ranking and every `r_j`;
   - `action = "spoil"`: it prints the ranking and every `r_j`.

The signature stops ballots encrypted at home. The `action` stops a voter from challenging a
ballot, keeping its randomness and then casting it, which would prove their vote.

## 8. The count

In every step, "encrypt" means `r = 1`, "shuffle" means a full mix of **one ballot's columns** by
all trustees, and "decrypt" means threshold decryption with proofs.

**Prepare:**

1. Mix the accepted ballots across voters (section 5, one tuple per ballot).
2. **To candidate order (variant of Protocol 4).** Encrypt the preference row `1..m`, shuffle,
   decrypt the candidate row, sort by candidate. Drop the ballot unless the candidates are exactly
   `1..m`. Result: `P_i = E(rank of candidate i)` and weight `W = E(1)`.

**Each round (Protocol 1a):**

1. **First-preference form (Protocol 2).** Encrypt the candidate row, shuffle, decrypt the
   preference row, sort by preference. Give the first column weight `W` and the others `E(0)`.
   Shuffle the candidate and weight rows, decrypt the candidate row, sort. (The paper also shuffles
   the preference row here. We keep it from before the step, so we don't need to.) Each ballot now
   has weights `W′_i`: `W` for its current first choice, 0 for the rest.
2. **Tally (Protocol 1b).** For each candidate, `T_i = ⊕ W′_i` over all ballots. Decrypt `T_i`.
3. **Reweight, if anyone is elected (Protocol 1c).** With `t_i` the tally and `q` the quota,
   `a_i = ⌊D(t_i − qS) / t_i⌋`. For each ballot, `W` becomes the sum of `a_i ⊗ W′_i` over the
   elected candidates and `D ⊗ W′_i` over the others. Then `S ← S·D`.
4. **Remove the elected or eliminated candidates `C` (Protocols 1d, 3, 4).** Add a tag row,
   `X_i = E(1)` for `i ∈ C` and `E(0)` otherwise. Encrypt the candidate row, shuffle, decrypt the
   preference row, sort. For each column `ℓ`, subtract the tags up to it:
   `P_ℓ ← E(ℓ) ⊖ (X_1 ⊕ … ⊕ X_ℓ)`. Shuffle, decrypt the candidate row, sort, and drop the
   columns in `C`.

## 9. Cost

A 2048-bit `N` means 4096-bit arithmetic: 60 to 100 ms per exponentiation with Python's `pow`. A switch on tuples of width `t` costs about `6t` of them to make and prove,
and `4t` to check.

| Step (200 ballots, 5 candidates, 5 trustees) | Exponentiations to prove |
| --- | --- |
| Mix across voters | 202,000 |
| To candidate order | 96,000 |
| One tally with 5 candidates | 192,000 |
| One removal with 5 candidates | 240,000 |

For test election 09 (3 rounds), that adds up on one core to:

- **Shuffles:** about 1.1 million exponentiations to prove and 0.7 million to check.
- **Decryptions:** about 9,400, with 3 shares each. Making a share takes about 0.7 s and checking
  one about 0.5 s.

That is 35 to 60 hours of one core. The count can use many cores: the 20 threads of our computer gave
a 12-fold speed-up, so we expect the full demo to take 3 to 5 hours. We have not run it yet. Tests use
a small `N`: with 128 bits, the same election takes about 40 seconds. Key setup takes about 20
seconds.

**Board size.** Proofs take about 4.2 kB per switch for each ciphertext in a tuple. That is 28 MB for one
trustee's mix across voters, and about 1 GB for the whole demo. Leaving the commitments out of the
shuffle proofs saves about half.

## 10. How this was checked

A throwaway script ran sections 2–5 and 8 with a 320-bit `N` and 128-bit challenges: threshold
decryption with several sets of 3 trustees, both share-proof equations, both switch settings, and
a full encrypted count of test election 03, which gave the expected tallies and winners. It used
plain shuffles instead of the network and skipped the hashing and signatures.

All sections are now implemented in `stv/`, with their own tests. The encrypted count gives the exact
expected result for all 9 test elections, and for a small election at the full key size.
