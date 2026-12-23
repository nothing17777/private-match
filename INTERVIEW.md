# 12 questions to expect about this code

**1. What does the protocol compute, and who learns what?**
The platform learns the exact number of shared customers. Both learn the (optionally noisy) count and
total spend. Both learn the other list's size. See `run_platform` and `run_store` in `src/protocol.cpp`.

**2. Why do matches line up after double masking?**
Each side raises a hashed ID to its own secret: `H(x)^(k1*k2) == H(x)^(k2*k1)`. See `mul` and
`hash_to_point` in `src/group.cpp`, and the commutativity check in `test_group` (`tests/test_main.cpp`).

**3. Why not exchange SHA-256 hashes of emails?**
Emails are guessable, so anyone can hash candidates and compare. `tools/attack_hashes.cpp` recovers
every name-style address in its synthetic list. Secret exponents stop offline guessing.

**4. What is each shuffle for?**
Three `shuffle` calls in `src/protocol.cpp`: the platform's list, the returned list (so the platform
cannot map results to its own emails), and the store's rows (so a match does not name a row).

**5. How is the sum computed without seeing amounts?**
Exponential ElGamal: `Enc(m) = (rG, mG + r*pk)`; adding ciphertexts adds plaintexts. See `encrypt`
and `add` in `src/elgamal.cpp`. Only the store holds the secret key.

**6. Why is the total re-randomised before it goes back?**
The store made every ciphertext and knows their randomness, so a plain sum could reveal which rows
were added. `run_platform` starts the total from a fresh encryption.

**7. Why does decryption need a search, and what does it cost?**
Decryption gives `mG`, not `m`. `decrypt` uses baby-step giant-step, about `2*sqrt(range)` group
operations. That is why `--cap` and the range limit exist, and why large noise makes it slower.

**8. What attack does the noise stop?**
Differencing: run with and without one person and subtract (`tools/attack_dp.cpp`). Noise bounds a
single release to `e^eps / (1 + e^eps)` accuracy. Repeating the query averages the noise away, and
nothing here tracks a privacy budget.

**9. Why discrete noise, and why noise the sum too?**
Floating-point samplers can leak through rounding; `discrete_laplace` in `src/dp.cpp` uses only
integers (Canonne, Kamath, Steinke). A noisy count is useless if the exact sum still changes by one
person's spend. The sum's sensitivity is `cap`, enforced by clipping in `run_store`.

**10. What if a party is dishonest?**
The protocol assumes semi-honest parties. A party can submit a one-item list to test one person,
skip clipping, or return wrong values, and nothing detects it. Fixing that needs zero-knowledge
proofs or a different protocol.

**11. How is hostile input handled?**
`Connection::receive` (`src/net.cpp`) checks type and size before allocating and has one deadline per
frame. `Reader` (`src/wire.cpp`) bounds-checks reads, checks counts against actual bytes, and rejects
invalid, identity and duplicate points. `tests/fuzz.cpp` mutates these inputs.

**12. How would you scale it?**
Cost is a few scalar multiplications per item, run through `parallel_for`. Next steps: stream in
chunks instead of one frame per list, let both sides compute at once, batch point operations, pack
several values per ciphertext (needs a scheme such as Paillier), and hash into buckets to bound memory.
