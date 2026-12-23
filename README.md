# private-match

An educational C++20 implementation of private set intersection for ad measurement. A store and an
ad platform learn **how many customers they share and what those customers spent**, without showing
each other their lists.

> Educational and unaudited. Do not use it on real personal data.

**[Run it live and try to steal the emails](https://nothing17777.github.io/private-match/)** or
**[step through a recorded run](https://nothing17777.github.io/private-match/steps.html)**

![Two customer lists, what each side receives, and an attack that reads nothing](docs/img/share.png)

The live page runs a JavaScript version of the protocol (`docs/protocol.js`, `docs/ristretto.js`) with both
sides in one tab and no noise. `node --test tests/web_test.mjs` compares its group operations byte for byte
with libsodium. It is not constant time and is only for the demo.

## Quick start

Needs a C++20 compiler, make and libsodium 1.0.18 or later.

```sh
sudo apt-get install g++ make pkg-config libsodium-dev   # Ubuntu
sh scripts/build_libsodium.sh                            # or build it locally in third_party/

make -j4
./build/pmatch gen --dir . --platform 1000 --store 800 --overlap 300   # synthetic CSVs
./build/pmatch platform --input platform.csv &            # listens on 127.0.0.1:7788
./build/pmatch store --input store.csv
```

Options: `--mode count|sum`, `--epsilon 1` (noise; default off), `--cap 50000` (cents per customer),
`--threads`, `--port`, `--timeout`. Both sides must use the same mode, epsilon and cap.

## The protocol

This follows the DDH-based Private Intersection-Sum protocol (figure 2) of Ion, Kreuter, Nergiz,
Patel, Saxena, Seth, Raykova, Shanahan and Yung, "On Deploying Secure Computing: Private
Intersection-Sum-with-Cardinality", IEEE EuroS&P 2020 ([eprint 2019/723](https://eprint.iacr.org/2019/723)).
The idea goes back to Meadows (1986) and Huberman, Franklin and Hogg (1999).

1. Each side picks a secret number. The store also makes an encryption key pair.
2. The platform hashes each email to a point, multiplies by its secret, shuffles, sends.
3. The store multiplies those by its own secret, shuffles, sends them back.
4. The store sends its own emails masked with its secret, each with its amount encrypted, shuffled.
5. The platform applies its secret to those. Equal emails now give equal points, because the order of
   the two multiplications does not matter.
6. The platform adds the encrypted amounts of the matches, re-randomises the total, and sends it.
7. The store decrypts only the total and reports it back.

Differences from the paper: ristretto255 instead of NIST P-256, and exponential ElGamal instead of
Paillier (the paper's appendix B discusses it for small values). libsodium provides the group but no
homomorphic encryption, so the ElGamal layer (`src/elgamal.cpp`, about 80 lines) is written here
from libsodium group operations. No group arithmetic, hashing or random number generation is
implemented in this repository.

## Layout

| File | Contents |
|---|---|
| `src/protocol.cpp` | the two parties |
| `src/group.cpp`, `src/elgamal.cpp` | wrappers over libsodium; additive encryption |
| `src/dp.cpp` | integer noise sampler |
| `src/wire.cpp`, `src/net.cpp` | message parsing and validation; framing and timeouts |
| `src/data.cpp`, `src/main.cpp` | CSV and synthetic data; command line |
| `tools/` | benchmark, two attacks, walkthrough exporter |

## Differential privacy

**The attack.** The store runs the protocol with and without one person in its list. If the count
goes up, that person is on the platform's list.

**The defence.** The platform adds discrete Laplace noise to the count, and homomorphically to the
encrypted sum, before the store sees either (sampler: Canonne, Kamath and Steinke, NeurIPS 2020).
With both released, each gets half of epsilon. Spend is clipped to `cap`, which is the sum's
sensitivity.

**Measured** with `./build/attack_dp` (real protocol runs; 50% is guessing):

| epsilon | attacker knowing the baseline | theoretical limit | two queries | 20 repeats of two queries |
|---|---|---|---|---|
| off | 100.0 | 100.0 | 100.0 | 100.0 |
| 0.5 | 62.6 | 62.2 | 57.6 | 70.8 |
| 1.0 | 72.4 | 73.1 | 63.5 | 87.2 |
| 2.0 | 89.0 | 88.1 | 81.5 | 99.2 |

Count-only mode, 2000 trials per cell (400 for repeats), so expect about 2 points of sampling error.
In sum mode, an attacker combining both values with two queries scored 100 / 48.0 / 58.5 / 63.0 for
epsilon off / 0.5 / 1 / 2 (200 trials, about 7 points of error; the combining rule is a simple one,
not the best possible).

**What it does not do.** The platform computes the exact count itself, so noise only protects against
the store and anyone the result is shared with. List sizes are sent exactly, so the guarantee covers
the released count and sum, not the whole conversation. Repeating a query averages the noise away
(last column) and no privacy budget is tracked.

## Compared with exchanging hashed emails

The naive method is far faster and not private. `./build/attack_hashes` hashes 10,000 synthetic
emails (8,000 name-style, 2,000 random) and tries 2,068,480 name-style candidates:

| threads | recovered | time |
|---|---|---|
| 1 | 8000 of 10000 | 0.34 s |
| 4 | 8000 of 10000 | 0.11 s |

The 80% follows from how the list was made: the dictionary covers exactly the name-style pattern.
The point is that guessable inputs fall in well under a second. In the private protocol the values
on the wire depend on a secret exponent, so this offline attack does not apply. A dishonest party can
still *put* guesses into its own list.

## Benchmarks

`./build/bench` and `./build/bench 100000 18`, on an Apple M5 Pro (18 cores, 48 GB), macOS 26.6,
Apple clang 21, libsodium 1.0.23. The machine was busy with other work (load average 9 to 18), so
treat times as rough. Both parties in one process over loopback TCP; both lists have the given size,
half shared. Median of 3 runs for up to 10,000 items, a single run for 100,000.

| method | size | threads | seconds | bytes sent, both sides |
|---|---|---|---|---|
| naive | 1,000 | 1 | <0.001 | 32,018 |
| count | 1,000 | 1 / 4 | 0.099 / 0.041 | 96,142 |
| sum | 1,000 | 1 / 4 | 0.203 / 0.120 | 160,256 |
| naive | 10,000 | 1 | 0.002 | 320,018 |
| count | 10,000 | 1 / 4 | 0.998 / 0.425 | 960,142 |
| sum | 10,000 | 1 / 4 | 1.679 / 0.867 | 1,600,256 |
| naive | 100,000 | 1 | 0.039 | 3,200,018 |
| count | 100,000 | 1 / 4 / 18 | 10.49 / 4.03 / 1.74 | 9,600,142 |
| sum | 100,000 | 1 / 4 / 18 | 15.60 / 7.31 / 3.85 | 16,000,256 |

## Security

**Threat model:** two semi-honest parties, who follow the protocol but study what they receive. The
DDH assumption in ristretto255, with SHA-512 modelled as a random oracle.

**Leaks by design:** both list sizes (distinct entries); the exact count to the platform; the count and
sum to both; which shuffled rows matched to the platform.

**Not protected against:**
- A dishonest party: tiny or crafted inputs to test individuals, unclipped values, false results.
- Small intersections: a count of 1 with its sum identifies a purchase. There is no minimum size.
- The network: no TLS or authentication. It binds and connects to 127.0.0.1 only.
- Side channels: timing and memory use are not addressed, and keys are not wiped from memory.
- Repeated runs: no privacy budget.

## Testing

```sh
make test   # ASan + UBSan: unit and protocol tests, two-process test, 45 s fuzz
make fuzz   # 60 s mutation fuzz of parsers and live parties
```

Results are compared with a plain set intersection on 1,000 random inputs plus larger ones. The fuzzer
is a small mutation fuzzer (not coverage-guided). CI is in `.github/workflows/ci.yml`.

## Limitations

- IDs are matched as trimmed, lower-cased emails only.
- One frame per list, at most 1,000,000 items, all held in memory.
- The two parties take turns instead of computing at the same time.
- Decrypting the sum takes a search, so very small epsilon with a large cap is slow or rejected.
- The fuzzer has no coverage feedback.
