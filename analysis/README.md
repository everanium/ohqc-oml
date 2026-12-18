# Cryptanalytic, Algebraic, and Statistical Analysis of `ohqc-oml`

This directory contains the reproducible mathematical, cryptanalytic, algebraic, and empirical verification suite for the three security categories of `ohqc-oml` (`OHQC-OML-1`, `OHQC-OML-3`, and `OHQC-OML-5`):

1. **QROM `IND-CCA2` Dual-Strand Reductions, Epistemic `Origami-512` Cloaking, and Free-Oracle Survival:** Formal and empirical verification of `Theorem 2` reductions (`B_1` to `OHQC` under an unrestricted `O(1)` lattice `uSVP` oracle; `B_2` to `ML-KEM` under an unrestricted `O(1)` code `ISD` oracle), `OrigamiDerive` zero-regression `QROM` programmability, adaptive re-cloaking interception with `h_1 != h_1*` and `h_2 != h_2*` domain separation, and standalone `OHQC-{1,3,5}` + `ML-KEM-{768,1024}` bit-security bounds.
2. **Single-Equation Bimetric No-Go Theorems and Single-Ring Inversion Collapse:** Closed-form and discrete grid verification of `omega`-cancellation between `uSVP` row puncturing and decryption spike-hit `BER` (`< 5.0` bits across all decodable parameter tuples up to `n = 200,000`), column-vs-row `m = alpha * n_p` saddle-point curves, and algebraic/decryption failure proofs for single-ring inversions over `GF(2)[X]/(X^n - 1)`, `Z_q[X]/(X^n - 1)`, and `Z_(2q)[X]/(X^n - 1)`.
3. **Decryption Failure Rate (`DFR`) Isolation, `ML-KEM` Ring Bounds, `Origami-512` Cloaking `SAC`, and Canonical `KAT` Parity:** Exact **Model 2** concatenated `RS ∘ Dup_m-RM(1, 7)` `DFR` (`2^-127.9`, `2^-196.4`, `2^-257.0`) and discrete convolution `FIPS 203` `ML-KEM-{768,1024}` `DFR` (`2^-164.8`, `2^-174.8`) with dual-FO isolation proofs, exhaustive `Z_3329[X]/(X^256 + 1)` 16-bit signed Seiler Montgomery (`qinv = -3327`) and Barrett (`v = 20159`) 7-layer `NTT`/`InvNTT` interval propagation, `1088` and `1568`-byte `ct_2_cloaked` non-affinity and `SAC` avalanche checks, and independent pure-Python + Go canonical `KAT` verification.

Every suite in `analysis/run.py` prints its deterministic verification summary to standard output, removes temporary bytecode/build directories on exit, and verifies or records reference logs in `analysis/results/<suite>.txt`.

## Results

| Claim, within the stated model | Result | Suite |
|---|---|---|
| **A.** **QROM `IND-CCA2` Dual-Strand Survival and Adaptive Re-Cloaking Domain Separation:** Under `Theorem 2` (modeling the `SHAKE256` stream of `OrigamiDerive` as a quantum random oracle with zero heuristic collision assumptions on `OrigamiPermute512`), `OHQC-OML-{1,3,5}` achieves `Adv_CCA2(OHQC-OML) <= 2 * Adv_CCA2(OHQC) + eps_2nd_H2` under a free `O(1)` lattice `uSVP` oracle — surviving at **`141.3 / 128.6`**, **`208.9 / 194.9`**, and **`270.6 / 255.9` bits** (`ExD / CnD`; `135.0 / 202.3 / 263.9` bits under `MAGE-Stern` and `76.2 / 110.6 / 142.2` quantum walk bits under `KT17`) — and `Adv_CCA2(OHQC-OML) <= 2 * Adv_CCA2(ML-KEM) + eps_2nd_H1` under a free `O(1)` code `ISD` oracle — surviving at **`184 / 167` bits** (`ML-KEM-768`) and **`256 / 232` bits** (`ML-KEM-1024`), while hiding `ct_2` epistemically on the wire and intercepting `100%` of adaptive `ct_2*` re-cloaking queries (`h_1 != h_1*` and `h_2 != h_2*` with `eps_2nd <= 2^-126` at `q_RO = 2^64`) | holds | `qrom_combiner_bounds` |
| **B.** **Single-Equation `omega`-Cancellation No-Go Bound, Saddle Point, and Single-Ring Collapse:** In any single-equation `LWE`-with-spikes ring `b = A * s + e_dense + e_spike mod q`, decryption cross-multiplication bounds `t / n <= Lambda_max / (2 * omega + 1)` (`Lambda_max = 1.60` for `BER <= 40%`) while Bai-Galbraith Kannan `uSVP` uniqueness requires `m_uSVP ~ omega * log2(2*e*n / omega) / log2(q / (sqrt(2*pi*e)*sigma_e))` rows, cancelling `omega` identically and bounding `uSVP` row puncturing to **`< 5.0` bits** (`max = 4.81` bits No-`DOOM`, `0.00` bits with cyclic `DOOM`) across all decodable parameter tuples up to `n = 200,000`; the `129.52`-bit (`116.03`-bit `DOOM`) column-vs-row saddle point at `n_p* = 6,612` holds only for square `m >= n_p` oracles and collapses to `0.90 / 0.00` bits at `m_uSVP = 127`; single-ring inversions over `GF(2)`, `Z_q`, and `Z_(2q)` either raise decryption `BER` to `41.90%..50.00%` (`DFR = 1.0`), leave `98.87%..99.19%` zero-noise rows (`0` lattice bits), or split via `CRT` into an `OR`-vulnerability | holds | `bimetric_nogo_saddle` |
| **C.** **Standalone `Model 2` & `FIPS 203` Decryption Failure Rates and Dual-FO `DFR` Isolation:** Exact tilted generating-function evaluation under **Model 2** (fixed integer product sum `sum_i (Z(x)*Z(r2))_i = omega * omega_r` with `1/2` uniform-codeword tie-breaking) yields standalone `DFR` upper bounds **`2^-127.9`** (`OHQC-1`), **`2^-196.4`** (`OHQC-3`), and **`2^-257.0`** (`OHQC-5`), while exact discrete convolution over `Z_3329[X]/(X^256 + 1)^k` yields **`2^-164.8`** (`ML-KEM-768`) and **`2^-174.8`** (`ML-KEM-1024`); unlike single-FO parallel PKE coupling (`valid = valid_1 & valid_2`), which leaks intact-key reaction bits (`2^+26.0` bound blowup at `q_RO = 2^48`) if one PKE degrades to `2^-50`, `OHQC-OML`'s independent dual-FO implicit rejections isolate each strand's `DFR` completely (`0` cross-strand reaction leakage) | holds | `dfr_isolation` |
| **D.** **`Z_3329[X]/(X^256 + 1)` Isomorphism, 16-Bit Signed Seiler/Barrett Intervals, and `Compress_d` Exactness:** `q = 3329` is prime (`q - 1 = 256 * 13`), `ord_3329(17) = 256`, `128 / 128` bit-reversed `ZETAS` and `GAMMAS` match `FIPS 203` Appendix A with `prod_(i=0..127) (X^2 - GAMMAS[i]) == X^256 + 1 mod 3329`, and `InvNTT(NTT(a) o NTT(b)) == a * b mod (X^256 + 1, 3329)` holds across `100%` of polynomial and monomial pairs; exhaustive evaluation over all `65,536` `int16` inputs confirms signed Barrett (`v = 20159`) lands in `[-1664, 1664]` and Seiler `fqmul` (`qinv = -3327`) lands in `[-2492, 2494]`; exact 7-layer interval propagation proves `int16` safety across forward `NTT` (`[-12670, 16006]`, `4.81q`, zero intermediate reductions) and lazy-Barrett `InvNTT` (`[-3469, 13312]`, `4.00q`, whereas unreduced `InvNTT` overflows `int16` at layer `4`); division-free `Compress_d` multipliers (`5039 >> 24 + corr` and `1290168 >> 32`) match exact rounding across `3,329 / 3,329` residues for `d in {1, 4, 5, 10, 11}` with tight error `832 / 104 / 52 / 2 / 1`, and `((3328 - c) >> 31)` rejects `767 / 767` non-canonical 12-bit values `>= 3329` | holds | `mlkem_ntt_bounds` |
| **E.** **`Origami-512` Cloaking Balance, Non-Affinity, `1088 / 1568`-Byte `SAC`, and `paramID` Isolation:** Across `1088`-byte (`OHQC-OML-1`) and `1568`-byte (`OHQC-OML-3`, `OHQC-OML-5`) `OHQC-OML-v1-CLOAK` masks, bit balance stays within `0.4989..0.4999`, 256-bin byte `chi^2` (`df = 255`) remains in `269.0..278.7`, first-order non-affinity `f(a) ⊕ f(b) ⊕ f(c) ⊕ f(a ⊕ b ⊕ c)` achieves `49.92%..50.06%` Hamming weight (`0` linear/affine collapse), length-prefixed framing shifts never collide (`100%` distinct), 1-bit flips in `ss_1`, `pkDigest`, `h_1`, `ct_1`, or `paramID` flip **`49.93%..50.08%`** of `ct_2_cloaked` bits (and `49.75%..50.17%` of `OHQC-OML-v1-COMB` `ss` bits across all 6 combiner inputs), and cross-suite pairs `(1, 3)`, `(1, 5)`, and `(3, 5)` exhibit `~50.0%` pairwise Hamming distance with `0` collisions | holds | `cloak_avalanche` |
| **F.** **Independent Pure-Python and Go Canonical `KAT`, Dual Canonicality, and Implicit-Rejection Parity:** A self-contained pure-Python implementation of `FIPS 203` `ML-KEM-{768,1024}`, `OHQC-{1,3,5}`, `OrigamiPermute512`/`Inv`, `OrigamiDerive`, `OrigamiAONT`/`Inv`, and `OHQC-OML-{1,3,5}` reproduces `100%` of canonical `ML-KEM-{768,1024}` (`10` vectors) and `OHQC-OML-{1,3,5}` (`15` vectors) `SHA-256` and hex digests (`pk`, `pk_1`, `pk_2`, `ct`, `ct_1`, `ct_2_uncloaked`, `ct_2_cloaked`, `pkDigest`, `h_1`, `h_2`, `ss_1`, `ss_2`, `ss`, `rej_ss_tamper_ct1`, `rej_ss_tamper_ct2`), enforces dual `pk_1` top-bit and `pk_2` `< 3329` rejection, and cross-checks `go test -run TestCanonicalKAT` when `ohqc_oml.go` is present | holds | `kat_consistency` |
| **G.** **Reduced-Round `Origami-512` Differential, Linear, `Rotational-XOR`, Integral, and Exact 16-Round Word-Activity Audit:** As a defense-in-depth non-degeneracy audit (all `QROM` reductions rest solely on `SHAKE256`), full `512 x 512` `SAC` (`N = 1,024 / bit`) activates `100%` of `262,144` bit pairs at **`R = 2`** (`meanHW = 0.5000`, vs `0.0020..0.0066` on `MSB` flips for pure T-functions and `max |p - 0.5| = 0.5000` at `R = 2` without `BitRev64`/folds); threshold-straddling differentials (`tau_1d - 1 vs tau_1d`, `tau_pair - 1 vs tau_pair`), `130,816`-pair `BIC`, boomerang quartets (`0 / 16,384` returns), cross-constant `C_R(x) = P2_R^-1(P1_R(x))`, and `Lambda`-set integrals (`d in {4, 8, 12}`, `0 / 512` balanced bits) reach uniform noise from **`R = 2`** onward while `Rotational-XOR` symmetry breaks at **`R = 1`**; exact 255-state Tropical `DP` over the oracle-verified `ARX` word-activity hull (`7 / 16` tuples, `0` gap) proves **`26`** active 64-bit `S-unit`s (`50 / 46 / 44` for boomerang quartets), **`68`** differential `ADD64` gates, and **`45 / 46`** linear `ADD64` gates over `16` rounds, with trivial `S_8` lane-automorphism group (`|Aut| = 1 / 40,320`) and `GF(2)` constant rank `16 / 16` | holds | `origami_reduced_round` |

---

### A. QROM `IND-CCA2` Dual-Strand Reductions, Epistemic Cloaking, and Free-Oracle Survival

`OHQC-OML` couples an outer code-based `OHQC-{1,3,5}` keypair `(pk_1, sk_1)` over `GF(2)[X]/(X^n - 1)` with an inner module-lattice `ML-KEM-{768,1024}` keypair `(pk_2, sk_2)` over `Z_3329[X]/(X^256 + 1)^k`. During encapsulation, `OHQC` produces `(ct_1, ss_1)`, `ML-KEM` produces `(ct_2, ss_2)`, `ct_2` is cloaked at zero byte overhead via `ct_2_cloaked = ct_2 ⊕ OrigamiDerive("OHQC-OML-v1-CLOAK", ss_1, byte(paramID) || pkDigest || h_1)`, and the final 32-byte shared secret is derived via `OrigamiDerive("OHQC-OML-v1-COMB", ss_1 || ss_2, byte(paramID) || pkDigest || h_1 || h_2)`.

Suite `qrom_combiner_bounds` (`qrom_combiner_bounds.py`, `results/qrom_combiner_bounds.txt`) verifies:

1. **Epistemic Ciphertext Hiding and `QROM` Programmability:** Because `OrigamiDerive` XORs `SHAKE256("OHQC-v1-SHAKE" || transcript)` with the deterministic `Origami-512` duplex-counter stream, XORing with any fixed permutation stream is a bijection on `{0, 1}^L` (`Delta_TV = 0`). Once `ss_1` is replaced by a uniform 256-bit key in the `OHQC` `IND-CCA2` game, `ct_2_cloaked` is computationally indistinguishable in `QROM` from uniform random bytes `U(|ct_2| B)`, hiding the `ML-KEM` ciphertext from passive wiretappers unless `QCSD` is broken first.
2. **Adaptive Re-Cloaking Defense in Reduction `B_2`:** Even when an adversary holds `sk_1` (or a free `O(1)` `ISD` oracle), recovers `ct_2*`, re-cloaks `ct_2*` under a distinct outer ciphertext `ct_1 != ct_1*`, and queries `Decaps(ct_1, ct_2_recloaked)`, Reduction `B_2` unmasks `ct_2_hat == ct_2*` using its own `sk_1` without querying the `ML-KEM` decapsulation oracle and answers directly with `COMB(ss_1_alt || ss_2^(b), paramID || pkDigest || h_1 || h_2)`. Since `ct_1 != ct_1*` implies `h_1 != h_1*` up to a `SHAKE256` second-preimage (`eps_2nd <= 4 * q_RO^2 / 2^256 = 2^-126` at `q_RO = 2^64`), the re-cloaked combiner output is statistically independent of the challenge key (`50.13%` empirical Hamming distance).

| Suite | `pk` (B) | `ct` (B) | Intact `QCSD + MLWE` (`AND`) | Free `O(1)` Lattice `uSVP` Oracle (`OHQC` Survival) | Free `O(1)` Code `ISD` Oracle (`ML-KEM` Survival) |
| :--- | ---: | ---: | :---: | :---: | :---: |
| **`OHQC-OML-1`** | `3,425` | `5,521` | `184.0b` CL / `167.0b` Q (cloaked) | **`141.3b` `ExD` / `128.6b` `CnD`** (`135.0b` `MAGE`, `76.2b` `KT17`) | **`184b` CL / `167b` Q** (`ML-KEM-768`, `beta = 632`) |
| **`OHQC-OML-3`** | `6,082` | `10,546` | `256.0b` CL / `232.0b` Q (cloaked) | **`208.9b` `ExD` / `194.9b` `CnD`** (`202.3b` `MAGE`, `110.6b` `KT17`) | **`256b` CL / `232b` Q** (`ML-KEM-1024`, `beta = 878`) |
| **`OHQC-OML-5`** | `8,805` | `15,989` | `270.6b` CL / `232.0b` Q (cloaked) | **`270.6b` `ExD` / `255.9b` `CnD`** (`263.9b` `MAGE`, `142.2b` `KT17`) | **`256b` CL / `232b` Q** (`ML-KEM-1024`, `beta = 878`) |

---

### B. Single-Equation `omega`-Cancellation No-Go Bound and Single-Ring Inversions

Suite `bimetric_nogo_saddle` (`bimetric_nogo_saddle.py`, `results/bimetric_nogo_saddle.txt`) proves why dual-family survival against general `uSVP` and `ISD` oracles cannot be achieved inside a single linear ring equation:

1. **General `uSVP` Collapse vs Square-Oracle Saddle Point:** For a single-ring equation `b = A * s + e_dense + e_spike mod 521` (`n = 11,549, omega = 75, t = 56`), a restricted square-matrix `LWE` solver (`m = n_p`) faces a column-vs-row hypergeometric saddle point of `129.52` bits (`116.03` bits under cyclic `DOOM`) at `n_p* = m* = 6,612`. Against a general `uSVP` oracle, keeping all `n` columns and drawing `m_uSVP` spike-free rows makes the rescaled target vector `(zeta * s, e', 1)` the unique shortest lattice vector at `m_uSVP = 127..287` rows, collapsing row-puncturing work to `0.71..0.95` bits (`0.00` bits under `DOOM`).
2. **`omega`-Cancellation Inequality (`< 5.0` Bits up to `n = 200,000`):** Decryption cross-multiplication inflates coordinate spike hits to `lambda_hit = (2 * omega + 1) * (t / n) <= 1.60` (`BER <= 40%`), while `m_uSVP` scales linearly with `omega`. Their product `m_uSVP * (t / n)` cancels `omega` in numerator and denominator, bounding `uSVP` row puncturing strictly below `5.0` bits (`max = 4.81` bits at `n = 199,999, q = 257, omega = 100`) across all feasible decodable parameter tuples.
3. **Single-Ring Inversion Failures:** Over `GF(2)[X]/(X^n - 1)`, Euclidean and Hamming metrics coincide (`z^2 = z` on `{0, 1}`), so projected lattice noise raises `OHQC-1` decryption `BER` to `41.90%..50.00%` (`DFR = 1.0`) or merges into binary `QCSD` (`0` lattice bits); over `Z_q[X]/(X^n - 1)`, sparse lattice spikes merge with sparse `x` leaving `98.87%..99.19%` exact zero-noise coordinates (`0` lattice bits); over `Z_(2q) ~= GF(2) x Z_q`, sharing `y` across `CRT` channels induces an `OR`-vulnerability `min(W_ISD, W_LWE)`, while nesting `1088` B `ML-KEM-768` `ct_2` directly inside `OHQC-1`'s rate-`1/138` `ECC` payload requires `n >= 1,201,152` bits (`67.7x` ciphertext bloat vs `0` bytes for `Origami-512` `DEM` cloaking).

---

### C. Standalone `DFR` Verification, Dual-FO Isolation, and `QROM` Boosting

Suite `dfr_isolation` (`dfr_isolation.py`, `results/dfr_isolation.txt`) computes standalone failure probabilities for both constituent `KEM` families and verifies `QROM` failure isolation:

| Component | Used In | Error Model | Exact Variance / Noise Spread | Standalone `DFR` | Target Ceiling |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **`OHQC-1`** | `OHQC-OML-1` | **Model 2** `RS[46,16,31] ∘ Dup_3-RM(1,7)` | `Trunc Var: 3991.3 -> 2980.9` (`BER = 0.344935`) | **`2^-127.9`** | `< 2^-127` |
| **`OHQC-3`** | `OHQC-OML-3` | **Model 2** `RS[56,24,33] ∘ Dup_5-RM(1,7)` | `Trunc Var: 8292.9 -> 6539.6` (`BER = 0.363566`) | **`2^-196.4`** | `< 2^-192` |
| **`OHQC-5`** | `OHQC-OML-5` | **Model 2** `RS[90,32,59] ∘ Dup_5-RM(1,7)` | `Trunc Var: 13499.6 -> 10980.7` (`BER = 0.374973`) | **`2^-257.0`** | `< 2^-256` |
| **`ML-KEM-768`** | `OHQC-OML-1` | Exact discrete `Z` convolution (`k=3, du=10, dv=4`) | `sigma = 76.513` (`thr = floor(3329/4) = 832`) | **`2^-164.8`** (`2^-165.1` bit-avg) | `< 2^-128` |
| **`ML-KEM-1024`** | `OHQC-OML-3/5` | Exact discrete `Z` convolution (`k=4, du=11, dv=5`) | `sigma = 57.837` (`thr = floor(3329/4) = 832`) | **`2^-174.8`** (`2^-175.1` bit-avg) | `< 2^-128` |

Because `OHQC.Decaps` and `ML-KEM.Decaps_internal` perform independent constant-time Fujisaki-Okamoto re-encryptions and implicit rejections prior to `OHQC-OML-v1-COMB` rather than sharing a joint `valid = valid_1 & valid_2` mask, neither component's failure term enters the `QROM` reduction to the sibling strand.

---

### D. `Z_3329[X]/(X^256 + 1)` Algebra, 16-Bit Signed Intervals, and `Compress_d` Bounds

Suite `mlkem_ntt_bounds` (`mlkem_ntt_bounds.py`, `results/mlkem_ntt_bounds.txt`) exhaustively verifies all arithmetic invariants required by portable and `SIMD` (`AVX2`, `AVX-512`, `ARM64 NEON`) `ML-KEM-{768,1024}` kernels:

- **Cyclotomic Splitting and Isomorphism:** `17` has exact multiplicative order `256` modulo prime `q = 3329` (`17^128 mod 3329 = 3328`), all `128` `GAMMAS[i] = 17^(2*BitRev_7(i) + 1) mod 3329` are distinct quadratic non-residues, `prod_(i=0..127) (X^2 - GAMMAS[i]) == X^256 + 1 mod 3329`, and `InvNTT(MultiplyNTTs(NTT(a), NTT(b)))` matches schoolbook negacyclic multiplication bit-for-bit (`160 / 160`).
- **16-Bit Signed Barrett & Seiler Montgomery Bounds:** Across all `65,536` `int16` values `a in [-32768, 32767]`, signed Barrett reduction (`v = 20159`, including the 16-bit `mulhi16` `SIMD` form) reduces `a` modulo `3329` into `[-1664, 1664]`, unsigned 24-bit Barrett (`5039 >> 24`) is `100%` exact over `[0, 2 * 3329^2)`, and Seiler Montgomery `fqmul` (`qinv = -3327`) over all `258` centered twiddles maps `[-32768, 32767]` into `[-2492, 2494]`.
- **7-Layer `int16` Interval Propagation:** Forward `NTT` on `[0, 3328]` with zero intermediate Barrett reductions stays within `[-12670, 16006]` (`4.81q < 32767`) through layer `7`; Gentleman-Sande `InvNTT` with lazy Barrett reduction after layers `3` and `6` stays within `[-3469, 13312]` (`4.00q < 32767`), followed by `fqmul(*, 1441)` in `[-1743, 1743]` (whereas unreduced `InvNTT` overflows `int16` at layer `4`).
- **Division-Free `Compress_d` and `< 3329` Canonicality:** Both branchless constant-time multipliers (`5039 >> 24` with remainder correction and `1290168 >> 32`) match exact `round((2^d / 3329) * x) mod 2^d` across `3,329 / 3,329` residues for `d in {1, 4, 5, 10, 11}` (whereas `1290167 >> 32` exhibits `1` off-by-1 tie error per `d`), achieving tight decompression rounding bounds `832, 104, 52, 2, 1`; constant-time `((3328 - c) >> 31)` accepts `3,329 / 3,329` canonical 12-bit coefficients and rejects `767 / 767` non-canonical coefficients in `[3329, 4095]`.

---

### E. `Origami-512` Cloaking Balance, Non-Affinity, `SAC`, and Cross-Suite Isolation

Suite `cloak_avalanche` (`cloak_avalanche.py`, `results/cloak_avalanche.txt`) empirically audits `OrigamiDerive` on the exact `OHQC-OML-v1-CLOAK` (`1088` B and `1568` B) and `OHQC-OML-v1-COMB` (`32` B) domain surfaces:

- **Uniformity, Non-Affinity, and Framing:** Bit ones ratio (`0.4989..0.4999`), 256-bin byte `chi^2` (`269.01..278.66` for `df = 255`), adjacent 32-byte counter-block decorrelation (`49.93%..49.98%` Hamming distance), first-order non-affinity `f(a) ⊕ f(b) ⊕ f(c) ⊕ f(a ⊕ b ⊕ c)` (`49.92%..50.06%` Hamming weight), and length-prefixed `(domainTag, seed, ctx)` boundary shifts (`128 / 128` collision-free) pass across all three suites.
- **Full-Width `SAC` and Cross-Suite Isolation:** Single-bit flips in `ss_1`, `pkDigest`, `h_1`, upstream `ct_1`, or `paramID` flip `49.93%..50.08%` of all `8,704` (`1088` B) and `12,544` (`1568` B) bits of `ct_2_cloaked`, and `49.75%..50.17%` of `OHQC-OML-v1-COMB` `ss` bits across `ss_1`, `ss_2`, `pkDigest`, `h_1`, `h_2`, and `paramID`. Evaluating `paramID` pairs `(1, 3)`, `(1, 5)`, and `(3, 5)` on identical underlying material yields `~50.0%` pairwise Hamming distance across `pkDigest`, `h_1`, `mask_2`, `h_2`, and `ss` with `0` collisions.

---

### F. Independent Pure-Python and Go Canonical `KAT` Consistency

Suite `kat_consistency` (`kat_consistency.py`, `results/kat_consistency.txt`) executes a self-contained pure-Python reference implementation of `FIPS 203` `ML-KEM-{768,1024}`, `OHQC-{1,3,5}`, `Origami-512`, and `OHQC-OML-{1,3,5}` against all `10` standalone `ML-KEM` vectors and all `15` `OHQC-OML` vectors (`5` per suite), verifying bit-exact `SHA-256` digests and shared secrets across clean decapsulation, `ct_1` tampering, `ct_2` tampering, non-canonical `pk_1` top-bit rejection, and non-canonical `pk_2` (`>= 3329`) rejection, and invokes `go test -run TestCanonicalKAT` when `ohqc_oml.go` is present in the module root.

---

### G. Reduced-Round Differential, Linear, `Rotational-XOR`, Integral, and Structural Audit of `Origami-512`

All `QROM` `IND-CCA2` reductions of `OHQC` and `OHQC-OML` anchor strictly to `SHAKE256` and place zero cryptographic hardness assumptions on `Origami-512` (which acts in parallel via `XOR` inside `OrigamiDerive`, as a `SHAKE256`-keyed wide-block `Feistel` transform in `OrigamiAONT`, and as an ephemerally keyed second comparison accumulator in `OrigamiAcc`). Check `origami_reduced_round` (`results/origami_reduced_round.txt`) evaluates whether `Origami-512` exhibits any reduced-round differential, linear, rotational, boomerang, integral, or symmetry degeneracy across `R = 1..16` rounds:

1. **Reduced-Round `512 x 512` `SAC` and Structural Ablations (`R = 1..6`, `N = 1,024` per input bit):** Pure `TStep64` + `XOR` mixing leaves `MSB` perturbations trapped in `1.0..3.4` of `512` bits (`meanHW = 0.0020..0.0066`) through `R = 6` due to monotonic `LSB -> MSB` 2-adic propagation (`v2(T(x) - T(x')) >= v2(x - x')`), and omitting `BitRev64`/reflections (`TStep64 + laneRot + ARX`) still leaves deterministic unreached cells (`max |p - 0.5| = 0.5000`) at `R = 2`. Full `Origami-512` activates `100.00%` (`262,144 / 262,144`) of `SAC` cells by **`R = 2`** (`meanHW = 0.50001`, `max |p - 0.5| <= 0.0781` at `N = 1,024`).
2. **Crease-Threshold Differentials and `130,816`-Pair `BIC` (`R = 1..5`, `N = 16,384`):** Exact round-0 pre-fold inversion crafts input pairs landing directly astride the reflection thresholds `tau_1d[0] - 1` vs `tau_1d[0]` (`Fold1D`) and `a + b = tau_pair[0] - 1` vs `tau_pair[0]` (`PairHyperplaneCrease`) alongside `LSB-0` and `MSB-63` flips. All four differential classes reach `meanHW = 0.4998..0.5004` (`maxBias <= 0.0145`) at **`R = 2`**, and pairwise `BIC` across all `512 * 511 / 2 = 130,816` output bit pairs drops to `mean |Pr[dy_j ⊕ dy_k = 1] - 0.5| = 0.0031` (`max <= 0.0195`) from **`R = 2`** onward.
3. **`Rotational-XOR`, Boomerang Quartets, Cross-Constant `C_R`, and `Lambda`-Set Integrals:** Asymmetric NUMS thresholds (`tau_1d`, `tau_pair`), `BitRev64`, and round constants break `Rotational-XOR` symmetry `(x, rotl64(x, gamma))` for `gamma in {1, 8, 16, 32}` at **`R = 1`** (`meanHW = 0.4996..0.4999`, `maxBias <= 0.0152`, vs `maxBias = 0.5000` at `R = 1` and `0.3010..0.4977` at `R = 2` on an uncreased `Pure-ARX` control). Boomerang quartet return (`0 / 16,384` exact returns, `meanHD = 0.4999`, `minHD >= 210 / 512`), cross-constant forward-backward composition `C_R(x) = P2_R^-1(P1_R(x))` between round-constant halves `0..7` and `8..15` (`SAC = 0.4999`, `maxBias <= 0.0132`), and higher-order `Lambda`-set zero-sum integrals of dimensions `d in {4, 8, 12}` (`16`, `256`, and `4,096` texts across `32` cosets: **`0 / 512`** balanced bits for both `LSB` and `MSB` cubes vs `512 / 512` on `Pure-TFunc` `MSB` cubes) all reach uniform sample behavior from **`R = 2`** onward.
4. **Scaled `w = 8` `S-Unit` Spectrum (2-Bit `LSB` Affine Caveat) and Exact 16-Round Word-Activity Lower Bounds:** In `TStep(u) = u + ((u^2) | C)` with `(C & 5) == 5`, output bits `0` (`u_0 ⊕ 1`) and `1` (`u_1 ⊕ u_0 ⊕ C_1`) are `GF(2)`-affine, while `Fold1D(v, tau)` (`tau in [2^(w-2), 2^(w-1))`) acts identically on `MSB` `v_(w-1)` and affinely below `v2(tau)`. Consequently, an **isolated** single-lane `S-unit` whose `laneRot` places those 2 bits outside the active `Fold1D` borrow bits (such as `laneRot[0] = 0`) exhibits a 1-bit transition with `DDT / |LAT| = 256 / 256` (`|cor| = 1`) at `w = 8` (`132..232 / 256` when rotated into `[v2(tau) .. w - 2]`), which is subsequently broken across rounds by `PairHyperplaneCrease`, three stages of `ADD64` carry chains with odd rotations, and next-round `BitRev64`. Word-level active-component counts are therefore reported strictly as **structural diffusion lower bounds** rather than multiplied by independent per-S-box probabilities. Over the exhaustively verified 1-step `ARX` word-activity hull (`7 / 16` realizable binary tuples, `0` hull gap), exact 255-state Tropical dynamic programming across `R = 1..16` proves (with `0` heuristic window gap under both unconstrained adversarial crease-crossing `swap != swap'` and coherent crease `swap == swap'`):

| Rounds | `R=1` | `R=2` | `R=3` | `R=4` | `R=6` | `R=8` | `R=10` | `R=12` | `R=14` | `R=16` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Diff / Lin Active 64-Bit `S-Units` (`Free` & `Coh`)** | `1` | `2` | `5` | `6` | `10` | `13` | `16` | `20` | `23` | **`26`** |
| **Diff Active `ADD64` Gates (`Free` & `Coh`)** | `3` | `7` | `13` | `16` | `26` | `33` | `42` | `52` | `59` | **`68`** |
| **Lin Dual Active `ADD64` Gates (`Free / Coh`)** | `0 / 0` | `3 / 3` | `6 / 7` | `9 / 10` | `15 / 16` | `21 / 22` | `27 / 28` | `33 / 34` | `39 / 40` | **`45 / 46`** |
| **Boomerang Quartet `S-Units` (`Strict / R-1 / R-2`)** | — | — | — | `8 / 6 / 4` | `16 / 14 / 8` | `24 / 20 / 16` | — | `36 / 34 / 30` | — | **`50 / 46 / 44`** |

5. **Lane-Permutation Automorphism Group and Constant Independence:** Exhaustive evaluation over all `|S_8| = 40,320` lane permutations confirms that the constant-free round has trivial lane-permutation automorphism group (`|Aut| = 1`, identity only), and all sixteen `512`-bit `ROUND_CONST` and `TSTEP_CONST` round vectors have full `GF(2)` rank **`16 / 16`** (`ROUND_CONST` pairwise Hamming distance `227..291`, `mean = 255.80 / 512`).

---

## Reproducing

### Dependencies

Python 3.9 or later with `numpy`, plus Go (at the version in `go.mod`) when running the Go `TestCanonicalKAT` cross-check inside `kat_consistency`.

### Running

```
python3 analysis/run.py                             # run all 7 suites and verify/write results/*.txt
python3 analysis/run.py list                        # list all suites with expected run times
python3 analysis/run.py all --quick                 # run every suite with reduced grids (~20 s)
python3 analysis/run.py all --record                # regenerate analysis/results/*.txt (~200 s)
python3 analysis/run.py <suite> [--quick] [--record]
python3 analysis/run.py clean                       # remove temporary build/bytecode directories
```

Run from the module root. Temporary bytecode or build directories under `analysis/` are automatically removed on exit so the working tree remains clean.

| Path | Contents |
|---|---|
| `qrom_combiner_bounds.py` | `Theorem 2` `QROM` `IND-CCA2` dual-strand reductions, epistemic `Origami-512` `ct_2` cloaking, adaptive re-cloaking check, and `uSVP`/`ISD` survival bounds |
| `bimetric_nogo_saddle.py` | Single-equation `omega`-cancellation No-Go verifier (`< 5` bits up to `n = 200,000`), `m = alpha * n_p` saddle point, and `GF(2)` / `Z_q` / `Z_(2q)` collapse proofs |
| `dfr_isolation.py` | **Model 2** `OHQC-{1,3,5}` (`2^-127.9 / 2^-196.4 / 2^-257.0`) and `FIPS 203` `ML-KEM-{768,1024}` (`2^-164.8 / 2^-174.8`) standalone `DFR` & dual-FO isolation verifier |
| `mlkem_ntt_bounds.py` | Exhaustive `Z_3329[X]/(X^256 + 1)` `NTT` isomorphism, 16-bit signed Seiler Montgomery & Barrett 7-layer intervals, `Compress_d` bounds, and `< 3329` canonicality verifier |
| `cloak_avalanche.py` | Empirical `Origami-512` + `OrigamiDerive` keystream balance, non-affinity, `1088 / 1568`-byte `ct_2_cloaked` `SAC`, and `paramID in {1, 3, 5}` isolation verifier |
| `kat_consistency.py` | Self-contained pure-Python `FIPS 203` + `OHQC-OML` canonical `KAT` verifier (`10` `ML-KEM` + `15` `OHQC-OML` vectors) and conditional `go test -run TestCanonicalKAT` runner |
| `origami_reduced_round.py` | Reduced-round `Origami-512` `512 x 512` `SAC`/`BIC`, crease differentials, `Rotational-XOR`, boomerang, `Lambda`-set integral, `S_8` automorphism, and exact 16-round Tropical `DP` verifier |
| `results/` | Deterministic reference logs (`qrom_combiner_bounds.txt`, `bimetric_nogo_saddle.txt`, `dfr_isolation.txt`, `mlkem_ntt_bounds.txt`, `cloak_avalanche.txt`, `kat_consistency.txt`, `origami_reduced_round.txt`) |
