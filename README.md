## OHQC-OML: Interlocked Quasi-Cyclic Code + Origami-Cloaked Module-LWE Post-Quantum KEM (OHQC-OML-1, OHQC-OML-3, OHQC-OML-5) Go + Assembly Reference Library

Go + Assembly reference implementation of the **OHQC-OML** hybrid post-quantum key encapsulation mechanism across NIST Security Categories 1, 3, and 5 (**OHQC-OML-1**, **OHQC-OML-3**, **OHQC-OML-5**), interlocking an **OHQC** Hamming Quasi-Cyclic syndrome-decoding backbone over GF(2)[X]/(X^n - 1) with an **Origami-512**-cloaked **NIST FIPS 203 ML-KEM** Module-LWE rung over Z_3329[X]/(X^256 + 1):
1. **Orthogonal Dual-Assumption IND-CCA2 Survival (QCSD AND Module-LWE)**: Combines a code-based OHQC-{1,3,5} primary strand with a lattice-based ML-KEM-{768,1024} secondary strand through a full-transcript dual-stream `OrigamiDerive` (SHAKE256 ⊕ Origami-512) split-PRF combiner, retaining IND-CCA2 confidentiality whenever at least one hard problem remains intractable.
2. **Epistemic Ciphertext Cloaking of the Lattice Strand (`OHQC-OML-v1-CLOAK`)**: Masks the serialized ML-KEM ciphertext `ct_2` under a pseudorandom pad derived via `OrigamiDerive` from the OHQC shared secret `ss_1`, `pkDigest`, and `H(ct_1)`. Without breaking the OHQC quasi-cyclic syndrome-decoding ciphertext `ct_1`, an external observer sees a uniform random bitstring in place of the `(u, v)` Module-LWE ciphertext components.
3. **Strict Dual Public-Key Canonicality & Constant-Time Zero-Allocation Execution**: Enforces both OHQC unused trailing-bit rejection (`0xE0`, `0xF8`, `0xE0`) and the mandatory FIPS 203 Section 7.2 constant-time `< 3329` encapsulation-key modulus check across all 256 * k 12-bit polynomial coefficients, paired with unconditional Fujisaki-Okamoto re-encryption in both strands, 0 B/op and 0 allocs/op steady-state hot paths, and canary-verified stack/SIMD/GPR scrubbing across all execution tiers.

Built on **[everanium/ohqc](https://github.com/everanium/ohqc)**. Companion C + Assembly reference library: **[everanium/ohqc-oml-c](https://github.com/everanium/ohqc-oml-c)**.

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/ohqc-oml.svg)](https://pkg.go.dev/github.com/everanium/ohqc-oml)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/everanium/ohqc-oml)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)

---

## Overview

`ohqcoml` interlocks two algebraically independent post-quantum KEM families without sharing rings, error distributions, or decoding pipelines:

- **Primary Code-Based Backbone (OHQC-1, OHQC-3, OHQC-5)**: Quasi-cyclic binary syndrome decoding over primitive prime degrees n (ord_n(2) = n - 1) with concatenated Reed-Solomon + duplicated RM(1,7) codes, division-free 192-bit fixed-point Robert Floyd support sampling with hybrid constant-time Step 3 word scatter (9/10-stage `512`/`1024`-slot coalesced monotone Nassimi-Sahni butterfly routing on `purego` and `arm64` NEON; 100% register-resident `ZMM`/`YMM`/`XMM` word accumulators on `x86-64` SIMD tiers), Origami-AONT wide-block pre-conditioning, dual blinded FO ciphertext verification, and Model 2 decryption failure rates 2^-127.9 (OHQC-1), 2^-196.4 (OHQC-3), and 2^-257.0 (OHQC-5).
- **Cloaked Lattice Rung (NIST FIPS 203 ML-KEM-768 & ML-KEM-1024)**: Self-contained, division-free, constant-time implementation of the final August 2024 NIST FIPS 203 standard (`G(d || byte(k))`, `SampleNTT(SHAKE128(rho || j || i))`, 7-layer NTT / InvNTT over Z_3329[X]/(X^256 + 1), constant-time `Compress_d` / `Decompress_d`, and implicit rejection `J(z || ct)`), bit-identical to Go `crypto/mlkem`.
- **Transcript-Bound Origami-512 Cloaking & Split-PRF Combiner**:
  - `pkDigest = SHAKE256("OHQC-OML-v1-PK" || byte(paramID) || pk_1 || pk_2)[0:32]`
  - `h_1 = SHAKE256("OHQC-OML-v1-CT1" || byte(paramID) || ct_1)[0:32]`
  - `mask_2 = ohqc.OrigamiDerive("OHQC-OML-v1-CLOAK", ss_1, byte(paramID) || pkDigest || h_1)`
  - `ct_2_cloaked = ct_2 ⊕ mask_2`
  - `h_2 = SHAKE256("OHQC-OML-v1-CT2" || byte(paramID) || ct_2_cloaked)[0:32]`
  - `ss = ohqc.OrigamiDerive("OHQC-OML-v1-COMB", ss_1 || ss_2, byte(paramID) || pkDigest || h_1 || h_2)`
- **Pre-Expanded Zero-Allocation Key Handles**: `PublicKey{1,3,5}` pre-expands and caches both the OHQC public polynomial `h` and the transposed ML-KEM matrix `A_hat^T` alongside `H(pk_2)` and `pkDigest`, while `ExpandedSecretKey{1,3,5}` caches `s_hat`, `t_hat`, `A_hat^T`, `H(pk_2)`, `pkDigest`, and `z` under a `sync.RWMutex` for concurrent 0 allocs/op decapsulation and race-free in-place `Close()`.

---

## Public API

See **[API.md](API.md)** for the complete function-by-function specification, exact Go signatures, type definitions, error values, and parameter sizes.

| Category | Exported Symbols | Key / Seed | Ciphertext / State | Summary |
| :--- | :--- | :---: | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `Version{,Major,Minor,Patch}`, `SecretKeySeedSize`, `SharedSecretSize`, `OHQCOML{1,3,5}{PublicKey,Ciphertext,Coins}Size`, `MLKEM{Seed,Message,SharedSecret}Size`, `MLKEM{768,1024}{PublicKey,Ciphertext}Size` | 64–8,805 B | 1,088–15,989 B | Semantic version constants and exact byte-length constants for OHQC-OML-{1,3,5} and ML-KEM-{768,1024} |
| **[Tier Types & Dispatch](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `TierID`, `TierAuto`, `TierPureGo`, `TierPCLMUL`, `TierAVX2`, `TierAVX512`, `TierARM64`, `TierARMCrypto`, `Tier`, `TierCode`, `AvailableTiers`, `SetTier`, `SetTierCode`, `UseHardwareAcceleration`, `SelfTest`, `Zeroize` | — | — | Lockstep runtime ISA tier control (`OHQC_OML_FORCE_TIER` / `OHQC_OML_TIER`), CAST `SelfTest`, and DSE-safe `Zeroize` |
| **[Typed KEM (OHQC-OML-1/3/5)](API.md#3-strongly-typed-kem-api-ohqc-oml-1-ohqc-oml-3-ohqc-oml-5)** | `PublicKey{1,3,5}`, `ExpandedSecretKey{1,3,5}`, `KeyGen{1,3,5}`, `KeyGenDerand{,Into}{1,3,5}`, `ParsePublicKey{1,3,5}`, `ExpandSecretKey{1,3,5}`, `DecapsFromSeed{,Into}{1,3,5}` | 96–8,805 B | 5,521–15,989 B | Compile-time sized KEM handles with pre-expanded `A_hat^T`, 0 allocs/op `Encaps*` / `Decaps*`, and `Close()` zeroization |
| **[Polymorphic `ParamSet` API](API.md#4-polymorphic-paramset-kem-api)** | `ParamSet` (`OHQCOML1`, `OHQCOML3`, `OHQCOML5`), `PublicKey`, `ExpandedSecretKey`, `KeyGen`, `KeyGenDerand`, `ParsePublicKey`, `ExpandSecretKey`, `Encaps`, `EncapsDerand`, `DecapsFromSeed` | 96–8,805 B | 5,521–15,989 B | Algorithm-agile slice-based KEM interface parameterized by `ParamSet` |
| **[Standalone FIPS 203 Helpers](API.md#5-standalone-nist-fips-203-ml-kem-768-and-ml-kem-1024-helpers)** | `MLKEM768KeyGenDerand`, `MLKEM768EncapsDerand`, `MLKEM768DecapsSeed`, `MLKEM1024KeyGenDerand`, `MLKEM1024EncapsDerand`, `MLKEM1024DecapsSeed` | 64–1,568 B | 1,088–1,568 B | Standalone deterministic NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 reference entry points |

---

## Cryptographic Constructions & Parameters

### 1. Parameter Suites (OHQC-OML-1, OHQC-OML-3, OHQC-OML-5)

| Parameter / Wire Object | OHQC-OML-1 (NIST Cat 1) | OHQC-OML-3 (NIST Cat 3) | OHQC-OML-5 (NIST Cat 5) |
| :--- | :---: | :---: | :---: |
| `ParamSet` ID (`uint8`) | 1 (`0x01`) | 3 (`0x03`) | 5 (`0x05`) |
| Primary Code Backbone (`pk_1`, `ct_1`) | OHQC-1 (n = 17,669) | OHQC-3 (n = 35,851) | OHQC-5 (n = 57,637) |
| Cloaked Lattice Rung (`pk_2`, `ct_2`) | ML-KEM-768 (k = 3, d_u = 10, d_v = 4) | ML-KEM-1024 (k = 4, d_u = 11, d_v = 5) | ML-KEM-1024 (k = 4, d_u = 11, d_v = 5) |
| `pk_1` / `pk_2` Component Sizes | 2,241 B / 1,184 B | 4,514 B / 1,568 B | 7,237 B / 1,568 B |
| **Composite Public Key Size** (`pk_1 \|\| pk_2`) | **3,425 B** | **6,082 B** | **8,805 B** |
| `ct_1` / `ct_2_cloaked` Component Sizes | 4,433 B / 1,088 B | 8,978 B / 1,568 B | 14,421 B / 1,568 B |
| **Composite Ciphertext Size** (`ct_1 \|\| ct_2_cloaked`) | **5,521 B** | **10,546 B** | **15,989 B** |
| **Secret Key Seed Size** (`dk_1 [32] \|\| d [32] \|\| z [32]`) | **96 B** | **96 B** | **96 B** |
| **Encapsulation Coins Size** (`coins_1 \|\| coins_2`) | **64 B** (32 + 32) | **72 B** (40 + 32) | **80 B** (48 + 32) |
| **Shared Secret Size** (`ss`) | **32 B** | **32 B** | **32 B** |
| Isolated Strand Decryption Failure Rates (OHQC / ML-KEM) | 2^-127.9 / 2^-164.8 | 2^-196.4 / 2^-174.8 | 2^-257.0 / 2^-174.8 |

---

### 2. Interlocking Protocol & Failure Isolation

1. **Independent Key Generation & Dual Canonicality Validation**:
   - `KeyGenDerand` splits the 96-byte seed into `(seed_1 [32], d [32], z [32])`, generates `(pk_1, dk_1)` via OHQC and `pk_2` via final FIPS 203 `ML-KEM.KeyGen_internal(d, z)`, and outputs `pk = pk_1 || pk_2`.
   - `ParsePublicKey*` and `Encaps*` validate both `pk_1` (rejecting non-zero unused high bits in the final byte of `s`) and `pk_2` (scanning all 256 * k 12-bit coefficients in constant time with zero early exit and rejecting any coefficient >= 3329).
2. **Causal Backbone Cloaking & Transcript-Bound Split-PRF Combiner**:
   - Encapsulation computes `(ct_1, ss_1)` under OHQC and `(ct_2, ss_2)` under ML-KEM, derives `mask_2 = OrigamiDerive("OHQC-OML-v1-CLOAK", ss_1, paramID || pkDigest || h_1)`, cloaks `ct_2_cloaked = ct_2 ⊕ mask_2`, hashes `h_2 = SHAKE256("OHQC-OML-v1-CT2" || paramID || ct_2_cloaked)`, and derives `ss = OrigamiDerive("OHQC-OML-v1-COMB", ss_1 || ss_2, paramID || pkDigest || h_1 || h_2)`.
   - Decapsulation executes 100% branchlessly on ciphertext content: `OHQC.Decaps` recovers `ss_1` (or its constant-time implicit-rejection pseudorandom key on `ct_1` tamper), uncloaks `ct_2_hat = ct_2_cloaked ⊕ mask_2`, executes `ML-KEM.Decaps_internal` (with unconditional FO re-encryption and `J(z || ct_2_hat)` implicit rejection), and combines `(ss_1, ss_2)` with the full `(paramID, pkDigest, h_1, h_2)` transcript.
   - Modifying any bit of `ct_1` alters both `ss_1` and `h_1`, simultaneously scrambling `mask_2` (cascading into ML-KEM implicit rejection on `ct_2_hat`) and shifting the `OHQC-OML-v1-COMB` transcript context. Modifying any bit of `ct_2_cloaked` alters `h_2` and triggers ML-KEM implicit rejection without perturbing OHQC decoding.

---

## Hardware Acceleration

At package initialization, `ohqcoml` probes CPU capabilities (`cpu_amd64.go`, `cpu_arm64.go`), selects the highest supported tier, and synchronizes `ohqc.SetTier` in lockstep so both the OHQC code-based kernels and the ML-KEM / Keccak-f[1600] lattice kernels execute on the same tier:

| Tier | Architectures | Required ISA Extensions | Accelerated Hot Paths |
| :--- | :--- | :--- | :--- |
| **`avx512`** | Intel Ice Lake+, AMD Zen 4+ | AVX-512F/BW/DQ/VL + VPCLMULQDQ + GFNI | 512-bit ZMM `BaseMulAcc`, `Encode12`, `Decode12Check`, and XOR; 16-lane YMM Z_3329 NTT / InvNTT; 4-way ZMM SHAKE128x4 / SHAKE256x4 & `VPTERNLOGQ` Keccak-f[1600]; plus AVX-512 VPCLMULQDQ + GFNI + 16-word register-resident ZMM scatter + 8-way Origami-512 OHQC backbone |
| **`avx2`** | Intel Haswell+, AMD Zen 1+ | AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ | 16-lane YMM Shoup & Barrett NTT / InvNTT / `BaseMulAcc`, `Encode12`, `Decode12Check`, and XOR; 4-way YMM Keccak-f[1600]x4 (`SampleNTTx4` & fused `PRFCBD2x4`); BMI1 Keccak-f[1600]; plus AVX2 (8-word register-resident YMM scatter) OHQC backbone |
| **`pclmul`** | Intel Westmere+, AMD Bulldozer+ | SSE4.1 + PCLMULQDQ | 8-lane XMM Z_3329 polynomial kernels, 2-way XMM / 64-bit Keccak-f[1600], XMM XOR, plus SSE4.1 + PCLMULQDQ (4-word register-resident XMM scatter) OHQC backbone |
| **`arm64`** | Apple Silicon, AWS Graviton, ARMv8-A+ | NEON (ASIMD) + PMULL (FEAT_PMULL) | 8-lane NEON `SQRDMULH` / `SQDMULH` Shoup & Barrett NTT / InvNTT / `BaseMulAcc`, register-resident NEON 1-way / 2-way Keccak-f[1600] (`SampleNTTx2` / `PRFCBD2x2`), NEON `Encode12` / `Decode12Check` / XOR, plus NEON + PMULL (9/10-stage coalesced monotone butterfly scatter) OHQC backbone |
| **`purego`** | All architectures (`386`, `s390x`, `riscv64`, `wasm`, ...) | Portable 64-bit Go | Division-free constant-time 64-bit Z_3329 modular reduction, NTT / InvNTT / `BaseMulAcc`, `Compress_d`, Keccak-f[1600], and portable OHQC backbone (9/10-stage coalesced monotone butterfly scatter) |

> **Register and stack zeroization:** Hardware assembly routines run as `NOSPLIT` leaves that scrub any local spill slots, all touched SIMD vector registers (`PXOR` / `VPXOR` / `VPXORD`, executing `VZEROUPPER` strictly after vector register zeroing on x86-64; `VEOR` on ARM64), and scratch general-purpose registers before `RET`. Top-level KEM and standalone ML-KEM entrypoints bracket `//go:noinline` body functions with `preGrowSoftwareStack` (ensuring fresh goroutine stacks grow once prior to computing secret intermediates) and `wipeSoftwareStack` (`spBefore == spAfter`), while `omlScratchPool` zeroes active arenas prior to `sync.Pool.Put`. Verified by `TestFreshGoroutineStackNoSplitDuringWipe` and `TestFusedKernelsLeaveNoSecretInFrame` (`ohqc_oml_zeroize*_test.go`).

---

## Benchmarks

### 1. Intel Core i7-11700K (3.60 GHz, linux/amd64)

Single-goroutine latency in microseconds (µs/op; 0 allocs/op across `KeyGenDerandInto*`, `PublicKey*.EncapsDerand*`, and `ExpandedSecretKey*.Decaps*`):

| Operation | `purego` (µs) | `pclmul` (µs) | `avx2` (µs) | `avx512` (µs) | Speedup (`avx512` vs `purego`) |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **OHQC-OML-1 KeyGen** | 506.0 | 132.9 | 74.7 | **51.3** | 9.9x |
| **OHQC-OML-1 Encaps (`PublicKey1`)** | 974.5 | 282.2 | 186.6 | **134.9** | 7.2x |
| **OHQC-OML-1 Encaps (raw pk bytes)** | 1,058.7 | 351.2 | 231.2 | **168.0** | 6.3x |
| **OHQC-OML-1 Decaps (`ExpandedSecretKey1`)** | 1,643.4 | 496.2 | 327.8 | **247.2** | 6.6x |
| **OHQC-OML-1 DecapsFromSeed** | 2,168.4 | 653.4 | 434.0 | **320.4** | 6.8x |
| **OHQC-OML-3 KeyGen** | 1,256.8 | 251.9 | 143.5 | **97.3** | 12.9x |
| **OHQC-OML-3 Encaps (`PublicKey3`)** | 2,473.1 | 529.6 | 360.1 | **262.5** | 9.4x |
| **OHQC-OML-3 Encaps (raw pk bytes)** | 2,609.3 | 663.7 | 444.3 | **318.0** | 8.2x |
| **OHQC-OML-3 Decaps (`ExpandedSecretKey3`)** | 3,985.2 | 954.5 | 649.8 | **483.0** | 8.3x |
| **OHQC-OML-3 DecapsFromSeed** | 5,301.4 | 1,236.4 | 839.6 | **612.4** | 8.7x |
| **OHQC-OML-5 KeyGen** | 2,540.5 | 419.7 | 248.6 | **167.2** | 15.2x |
| **OHQC-OML-5 Encaps (`PublicKey5`)** | 5,101.2 | 882.7 | 616.7 | **438.1** | 11.6x |
| **OHQC-OML-5 Encaps (raw pk bytes)** | 5,336.0 | 1,088.7 | 740.0 | **520.6** | 10.2x |
| **OHQC-OML-5 Decaps (`ExpandedSecretKey5`)** | 8,293.4 | 1,593.5 | 1,106.1 | **809.1** | 10.3x |
| **OHQC-OML-5 DecapsFromSeed** | 10,967.1 | 2,079.8 | 1,417.6 | **1,026.2** | 10.7x |

### 2. AWS Graviton4 Neoverse-V2 (c8g.4xlarge, linux/arm64)

Single-goroutine latency in microseconds (µs/op; 0 allocs/op across `KeyGenDerandInto*`, `PublicKey*.EncapsDerand*`, and `ExpandedSecretKey*.Decaps*`):

| Operation | `purego` (µs) | `arm64` NEON + PMULL (µs) | Speedup (`arm64` vs `purego`) |
| :--- | ---: | ---: | :---: |
| **OHQC-OML-1 KeyGen** | 515.0 | **125.5** | 4.1x |
| **OHQC-OML-1 Encaps (`PublicKey1`)** | 999.4 | **280.7** | 3.6x |
| **OHQC-OML-1 Encaps (raw pk bytes)** | 1,069.5 | **343.9** | 3.1x |
| **OHQC-OML-1 Decaps (`ExpandedSecretKey1`)** | 1,668.2 | **472.9** | 3.5x |
| **OHQC-OML-1 DecapsFromSeed** | 2,207.3 | **632.5** | 3.5x |
| **OHQC-OML-3 KeyGen** | 1,314.9 | **231.6** | 5.7x |
| **OHQC-OML-3 Encaps (`PublicKey3`)** | 2,592.6 | **504.2** | 5.1x |
| **OHQC-OML-3 Encaps (raw pk bytes)** | 2,723.7 | **642.3** | 4.2x |
| **OHQC-OML-3 Decaps (`ExpandedSecretKey3`)** | 4,163.0 | **898.5** | 4.6x |
| **OHQC-OML-3 DecapsFromSeed** | 5,522.4 | **1,241.8** | 4.4x |
| **OHQC-OML-5 KeyGen** | 2,761.3 | **376.1** | 7.3x |
| **OHQC-OML-5 Encaps (`PublicKey5`)** | 5,513.3 | **834.4** | 6.6x |
| **OHQC-OML-5 Encaps (raw pk bytes)** | 5,711.5 | **1,071.3** | 5.3x |
| **OHQC-OML-5 Decaps (`ExpandedSecretKey5`)** | 8,884.7 | **1,587.4** | 5.6x |
| **OHQC-OML-5 DecapsFromSeed** | 11,709.5 | **1,977.3** | 5.9x |

---

## Security Scope & Physical Side-Channel Note

- **Dual-Assumption Hybrid IND-CCA2 Bound**: OHQC-OML binds the full public key `(pk_1, pk_2)` and both ciphertext components `(ct_1, ct_2_cloaked)` into the split-PRF combiner `OrigamiDerive("OHQC-OML-v1-COMB", ss_1 || ss_2, paramID || pkDigest || h_1 || h_2)` ([Giacon, Heuer, Poettering, PKC 2018](https://eprint.iacr.org/2018/024); [Bindel et al., PKC 2019](https://eprint.iacr.org/2018/903)). Confidentiality holds whenever either OHQC (QCSD + `OrigamiDerive`) or ML-KEM (Module-LWE + FIPS 202) retains IND-CCA2 security.
- **Scope of `ct_2` Cloaking**: `OrigamiDerive("OHQC-OML-v1-CLOAK", ...)` hides the ML-KEM ciphertext `ct_2` from passive and active observers who have not compromised `ss_1` (note that `pk_2` remains transmitted in the composite public key `pk = pk_1 || pk_2`).
- **Physical Power / EM Side Channels**: Constant-time software execution, division-free modular arithmetic, and unconditional Fujisaki-Okamoto re-encryption defend against remote and co-resident software timing/cache observers, but do not by themselves defeat physical differential power or electromagnetic (DPA/EMA) side-channel attacks on unmasked code-based or lattice decoders, which require hardware countermeasures or higher-order masking.

---

## Cryptanalytic & Algebraic Verification Suite (`analysis/`)

[`analysis/README.md`](analysis/README.md) provides reproducible verification tools validating the security, failure-rate, and algebraic properties of OHQC-OML:
- **Dual-Strand QROM IND-CCA2 Survival Bounds**: Evaluates hybrid split-PRF combiner bounds across OHQC-OML-1, OHQC-OML-3, and OHQC-OML-5.
- **Decryption Failure Rate (DFR) Isolation**: Verifies independent strand failure bounds (OHQC: 2^-127.9 / 2^-196.4 / 2^-257.0; ML-KEM: 2^-164.8 / 2^-174.8) and confirms zero error-amplification coupling across strands.
- **Origami-512 Cloaking Indistinguishability & Wire Efficiency**: Audits `ct_2_cloaked` bit/byte uniformity, avalanche diffusion, and composite bandwidth overhead across categories.
- **Canonical KAT Reproduction**: Cross-verifies all 10 standalone ML-KEM-{768,1024} and 15 OHQC-OML-{1,3,5} canonical test vectors.

---

## Reproduce

### 1. Run Complete Test Suite
```bash
# Run all unit tests, canonical KATs, stdlib crypto/mlkem interop, and zeroization tests:
go test -v -count=1 ./...

# Run under the Go race detector:
go test -race -count=1 ./...

# Verify portable purego build and cross-architecture compilation:
go test -tags purego -v -count=1 ./...
GOARCH=386 go test -tags purego -c -o /tmp/ohqcoml_386.test .
GOARCH=s390x go test -tags purego -c -o /tmp/ohqcoml_s390x.test .
GOARCH=arm64 go vet ./...
rm -f /tmp/ohqcoml_386.test /tmp/ohqcoml_s390x.test
```

### 2. Test Specific Execution Tiers
Set `OHQC_OML_FORCE_TIER` (or `OHQC_OML_TIER`) to force a specific execution tier across both `ohqcoml` and `ohqc` at startup:
```bash
OHQC_OML_FORCE_TIER=purego go test -v -count=1 ./...
OHQC_OML_FORCE_TIER=pclmul go test -v -count=1 ./...
OHQC_OML_FORCE_TIER=avx2 go test -v -count=1 ./...
OHQC_OML_FORCE_TIER=avx512 go test -v -count=1 ./...
OHQC_OML_FORCE_TIER=arm64 go test -v -count=1 ./...
```

### 3. Run Benchmarks
```bash
# Auto-selected tier with allocation accounting:
go test -run=^none -bench=. -benchmem ./...

# Benchmark individual tiers:
OHQC_OML_FORCE_TIER=purego go test -run=^none -bench=. -benchtime=500ms .
OHQC_OML_FORCE_TIER=pclmul go test -run=^none -bench=. -benchtime=500ms .
OHQC_OML_FORCE_TIER=avx2 go test -run=^none -bench=. -benchtime=500ms .
OHQC_OML_FORCE_TIER=avx512 go test -run=^none -bench=. -benchtime=500ms .
OHQC_OML_FORCE_TIER=arm64 go test -run=^none -bench=. -benchtime=500ms .
```

### 4. Run Cryptanalytic & Algebraic Verification Suite
```bash
python3 analysis/run.py list
python3 analysis/run.py all --quick
```

---

## Usage Example

```go
package main

import (
	"fmt"

	"github.com/everanium/ohqc-oml"
)

func main() {
	// 0. Optional power-on Known-Answer Self-Test (CAST)
	if err := ohqcoml.SelfTest(); err != nil {
		panic(err)
	}
	fmt.Printf("Active tier: %s\n", ohqcoml.Tier())

	// 1. Strongly-typed OHQC-OML-1 KeyGen, ParsePublicKey, Encaps, and pre-expanded Decaps
	pkBytes, dkSeed, err := ohqcoml.KeyGen1()
	if err != nil {
		panic(err)
	}
	sk := ohqcoml.ExpandSecretKey1(&dkSeed)
	defer sk.Close()
	ohqcoml.Zeroize(dkSeed[:])

	pk, err := ohqcoml.ParsePublicKey1(pkBytes[:])
	if err != nil {
		panic(err)
	}
	ct, ssSender, err := pk.Encaps()
	if err != nil {
		panic(err)
	}
	ssReceiver, err := sk.Decaps(ct[:])
	if err != nil {
		panic(err)
	}
	fmt.Printf("OHQC-OML-1 shared secret match: %v (pk=%d B, ct=%d B)\n",
		ssSender == ssReceiver, len(pkBytes), len(ct))

	// 2. Scrub ephemeral shared secrets when finished
	ohqcoml.Zeroize(ssSender[:])
	ohqcoml.Zeroize(ssReceiver[:])
}
```

---

## References

1. **Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)**
   National Institute of Standards and Technology (NIST).
   *Federal Information Processing Standards Publication 203 (FIPS 203)*, August 2024, [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203).

2. **Hamming Quasi-Cyclic (HQC): A Code-Based Key Encapsulation Mechanism**
   Carlos Aguilar Melchor, Nicolas Aragon, Slim Bettaieb, Loic Bidoux, Olivier Blazy, Jean-Christophe Deneuville, Philippe Gaborit, Edoardo Persichetti, Gilles Zemor, Jurjen Bos.
   *IEEE Transactions on Information Theory*, vol. 64, no. 5, 2018, and NIST Post-Quantum Cryptography Standardization Selection (2025).

3. **KEM Combiners**
   Federico Giacon, Felix Heuer, Bertram Poettering.
   *Public-Key Cryptography (PKC 2018)*, Part I, LNCS vol. 10769, pp. 190–218, [IACR ePrint 2018/024](https://eprint.iacr.org/2018/024); and Nina Bindel, Jacqueline Brendel, Marc Fischlin, Brian Goncalves, Douglas Stebila, *Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange*, *PQCrypto 2019*, [IACR ePrint 2018/903](https://eprint.iacr.org/2018/903).

4. **A Modular Analysis of the Fujisaki-Okamoto Transformation**
   Dennis Hofheinz, Kathrin Hovelmanns, Eike Kiltz.
   *Theory of Cryptography Conference (TCC 2017)*, Part I, LNCS vol. 10677, pp. 341–371, [IACR ePrint 2017/604](https://eprint.iacr.org/2017/604).

5. **SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions**
   National Institute of Standards and Technology (NIST).
   *Federal Information Processing Standards Publication 202 (FIPS 202)*, August 2015, [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202).

---

## Release Verification

Release tags, commits, and `SHA256SUMS` manifests (`SHA256SUMS.sig`) are signed with the project Ed25519 signing key:

- **Public key:** `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F andrew@encloud.blue`
- **Fingerprint:** `SHA256:Fo2/bsjgnGr4KtJZgr83Q4NE/ZGeY7dTOx7vzukqvAo`

```sh
printf 'andrew@encloud.blue ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F\n' > /tmp/ohqc-oml-allowed-signers
git -c gpg.ssh.allowedSignersFile=/tmp/ohqc-oml-allowed-signers verify-tag <tag>
ssh-keygen -Y verify -f /tmp/ohqc-oml-allowed-signers -I andrew@encloud.blue -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

---

## License

Dual-licensed under either:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

Copyright (c) 2026 Andrey Kuvshinov.
