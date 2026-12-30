## OHQC-OML: Interlocked Quasi-Cyclic Code + Origami-Cloaked Module-LWE Post-Quantum KEM (OHQC-OML-1, OHQC-OML-3, OHQC-OML-5) Go + Assembly Reference Library

Go + Assembly reference implementation of the **OHQC-OML** hybrid post-quantum key encapsulation mechanism across NIST Security Categories 1, 3, and 5 (**OHQC-OML-1**, **OHQC-OML-3**, **OHQC-OML-5**), interlocking an asymmetrically and symmetrically hardened **OHQC** Hamming Quasi-Cyclic syndrome-decoding backbone over GF(2)[X]/(X^n - 1) with an **Origami-512**-cloaked **NIST FIPS 203 ML-KEM** Module-LWE rung over Z_3329[X]/(X^256 + 1) at zero wire-size overhead:
1. **Orthogonal Dual-Assumption IND-CCA2 Survival (Hardened QCSD AND Module-LWE)**: Combines an asymmetrically and symmetrically hardened code-based OHQC-{1,3,5} primary strand (elevated Hamming weights 73 / 76, 76; 109 / 116, 116; 141 / 152, 152, constant-time coset-equivariant Soft-Margin GMD-RS concatenated decoding, and 320-bit division-free Floyd fixed-weight sampling) with a lattice-based ML-KEM-{768,1024} secondary strand through a full-transcript dual-stream `OrigamiDerive` (SHAKE256 ⊕ Origami-512) split-PRF combiner, retaining IND-CCA2 confidentiality whenever at least one hard problem remains intractable.
2. **Epistemic Ciphertext Cloaking of the Lattice Strand (`"OHQC-OML-v1-CLOAK"`)**: Masks the serialized ML-KEM ciphertext `ct_2` at zero extra wire bytes under a pseudorandom pad derived via `OrigamiDerive` from the OHQC shared secret `ss_1`, `pkDigest`, and H(`ct_1`). Without breaking the OHQC quasi-cyclic syndrome-decoding ciphertext `ct_1`, an external observer sees a uniform random bitstring in place of the (u, v) Module-LWE ciphertext components.
3. **Strict Dual Public-Key Canonicality & Constant-Time Zero-Allocation Execution**: Enforces both OHQC unused trailing-bit rejection (`0xE0`, `0xF8`, `0xE0`) and the mandatory FIPS 203 Section 7.2 constant-time < 3329 encapsulation-key modulus check across all 256 * k 12-bit polynomial coefficients, paired with unconditional Fujisaki-Okamoto re-encryption in both strands, zero hardware integer division instructions, 0 B/op and 0 allocs/op steady-state hot paths, and canary-verified stack/SIMD/GPR scrubbing across all execution tiers.

Paper (Preprint): **[OHQC, OHQC-OML, and Origami-512 (Zenodo DOI: 10.5281/zenodo.25777781)](https://doi.org/10.5281/zenodo.25777781)**. Built on **[everanium/ohqc](https://github.com/everanium/ohqc)**. Companion C + Assembly reference library: **[everanium/ohqc-oml-c](https://github.com/everanium/ohqc-oml-c)**.

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/ohqc-oml.svg)](https://pkg.go.dev/github.com/everanium/ohqc-oml)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/everanium/ohqc-oml)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)
[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25777781-blue.svg)](https://doi.org/10.5281/zenodo.25777781)

---

## Overview

`ohqcoml` interlocks two algebraically independent post-quantum KEM families without sharing rings, error distributions, or decoding pipelines, achieving full asymmetric code-based hardening alongside symmetric Origami-512 / `OrigamiAONT` hardening at zero wire-byte increase (0 extra bytes — public keys 3,425 / 6,082 / 8,805 B, ciphertexts 5,521 / 10,546 / 15,989 B, secret seeds 96 B, and shared secrets 32 B):

- **Primary Hardened Code-Based Backbone (OHQC-1, OHQC-3, OHQC-5)**:
  - **Elevated Hamming Weights**: Quasi-cyclic binary syndrome decoding over primitive prime degrees n in {17,669, 35,851, 57,637} (ord_n(2) = n - 1) with elevated weights (73 / 76, 76; 109 / 116, 116; 141 / 152, 152), raising standalone code-strand classical Key-Recovery ISD to 146.7 / 218.1 / 281.7 bits (MAGE-Stern; 147.8 / 218.9 / 282.4 bits 2L-BJMM), standalone KEM-minimum classical hardness to 144.3 / 214.7 / 277.7 bits (+9.3 / +12.4 / +13.8 bits = 623x / 5,263x / 14,048x over FIPS 207 HQC; 146.5 / 216.2 / 279.4 bits KEM-BJMM), and KT17 quantum walk security to 81.6 / 118.1 / 150.7 quantum gate bits (+5.4 / +7.5 / +8.6 bits).
  - **Constant-Time Coset-Equivariant Soft-Margin GMD-RS Concatenated Decoder**: Branchless multiplicity-preserving top-2 Walsh-Hadamard margin extraction (`FHT128Decode`) paired with zero-secret-lookup packed Batcher erasure ranking, 16 / 17 / 30 constant-time modified-syndrome Berlekamp-Massey errors-and-erasures trials across the full even erasure schedule, and exact binary concatenated Hamming-distance candidate selection (`GMDRSDecodeCT`), achieving certified Model 2 DFR upper bounds <= 2^-138.52 (OHQC-1), <= 2^-204.57 (OHQC-3), and <= 2^-263.31 (OHQC-5) to pair cleanly with ML-KEM-768 (2^-164.81) and ML-KEM-1024 (2^-174.76) under independent-strand failure isolation.
  - **320-Bit Division-Free Constant-Time Floyd Sampler & Symmetric Hardening**: 40 bytes per coordinate (floor(U * bound / 2^320) via 5-limb `bits.Mul64`, zero hardware integer divisions), bounding single-vector statistical distance to <= 2^-299.61 (< 2^-296; joint 3-vector TV <= 2^-298.02), paired with hybrid constant-time Step 3 word scatter (9/10-stage 512/1024-slot coalesced monotone Nassimi-Sahni butterfly routing on `purego` and `arm64` NEON; 100% register-resident ZMM/YMM/XMM word accumulators on x86-64 SIMD tiers), `OrigamiAONT` wide-block pre-conditioning, and dual blinded Fujisaki-Okamoto ciphertext verification.
- **Cloaked Lattice Rung (NIST FIPS 203 ML-KEM-768 & ML-KEM-1024)**: Self-contained, division-free, constant-time implementation of the final August 2024 NIST FIPS 203 standard (G(`d` || byte(k)), `SampleNTT` over SHAKE128(`rho` || j || i), 7-layer NTT / InvNTT over Z_3329[X]/(X^256 + 1), constant-time `Compress_d` / `Decompress_d`, and implicit rejection J(`z` || `ct`)), bit-identical to Go `crypto/mlkem`.
- **Transcript-Bound Origami-512 Cloaking & Split-PRF Combiner**:
  ```text
  pkDigest     = SHAKE256("OHQC-OML-v1-PK" || byte(paramID) || pk_1 || pk_2)[0:32]
  h_1          = SHAKE256("OHQC-OML-v1-CT1" || byte(paramID) || ct_1)[0:32]
  mask_2       = ohqc.OrigamiDerive("OHQC-OML-v1-CLOAK", ss_1, byte(paramID) || pkDigest || h_1)
  ct_2_cloaked = ct_2 ⊕ mask_2
  h_2          = SHAKE256("OHQC-OML-v1-CT2" || byte(paramID) || ct_2_cloaked)[0:32]
  ss           = ohqc.OrigamiDerive("OHQC-OML-v1-COMB", ss_1 || ss_2, byte(paramID) || pkDigest || h_1 || h_2)
  ```
- **Pre-Expanded Zero-Allocation Key Handles**: `PublicKey{1,3,5}` pre-expands and caches both the OHQC public polynomial h and the transposed ML-KEM matrix `A_hat^T` alongside SHA3-256(`pk_2`) and `pkDigest`, while `ExpandedSecretKey{1,3,5}` caches `s_hat`, `t_hat`, `A_hat^T`, SHA3-256(`pk_2`), `pkDigest`, and `z` under a `sync.RWMutex` for concurrent 0 allocs/op decapsulation and race-free in-place `Close()`.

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
| Primary Code Backbone (`pk_1`, `ct_1`) | OHQC-1 (n = 17,669; weights 73 / 76, 76) | OHQC-3 (n = 35,851; weights 109 / 116, 116) | OHQC-5 (n = 57,637; weights 141 / 152, 152) |
| Cloaked Lattice Rung (`pk_2`, `ct_2`) | ML-KEM-768 (k = 3, d_u = 10, d_v = 4) | ML-KEM-1024 (k = 4, d_u = 11, d_v = 5) | ML-KEM-1024 (k = 4, d_u = 11, d_v = 5) |
| `pk_1` / `pk_2` Component Sizes | 2,241 B / 1,184 B | 4,514 B / 1,568 B | 7,237 B / 1,568 B |
| **Composite Public Key Size** (`pk_1` \|\| `pk_2`) | **3,425 B** (0 B overhead) | **6,082 B** (0 B overhead) | **8,805 B** (0 B overhead) |
| `ct_1` / `ct_2_cloaked` Component Sizes | 4,433 B / 1,088 B | 8,978 B / 1,568 B | 14,421 B / 1,568 B |
| **Composite Ciphertext Size** (`ct_1` \|\| `ct_2_cloaked`) | **5,521 B** (0 B overhead) | **10,546 B** (0 B overhead) | **15,989 B** (0 B overhead) |
| **Secret Key Seed Size** (`dk_1` [32] \|\| `d` [32] \|\| `z` [32]) | **96 B** | **96 B** | **96 B** |
| **Encapsulation Coins Size** (`coins_1` \|\| `coins_2`) | **64 B** (32 + 32) | **72 B** (40 + 32) | **80 B** (48 + 32) |
| **Shared Secret Size** (`ss`) | **32 B** | **32 B** | **32 B** |
| Code-Strand Survival (KEM-MAGE / 2L-BJMM KR / KT17 Q) | 144.3 / 147.8 / 81.6 bits | 214.7 / 218.9 / 118.1 bits | 277.7 / 282.4 / 150.7 bits |
| Lattice-Strand Survival (FIPS 203 Core-SVP CL / Q) | 184 / 167 bits | 256 / 232 bits | 256 / 232 bits |
| OHQC Floyd Fixed-Weight Sampler (0-DIV) | 320-bit (40 B/coord, TV <= 2^-299.61) | 320-bit (40 B/coord, TV <= 2^-299.61) | 320-bit (40 B/coord, TV <= 2^-299.61) |
| Isolated Strand Certified DFR (OHQC GMD-RS / ML-KEM) | <= 2^-138.52 / 2^-164.81 | <= 2^-204.57 / 2^-174.76 | <= 2^-263.31 / 2^-174.76 |

---

### 2. Interlocking Protocol & Failure Isolation

1. **Independent Key Generation & Dual Canonicality Validation**:
   - `KeyGenDerand` splits the 96-byte seed into 32-byte components (`seed_1`, `d`, `z`), generates (`pk_1`, `dk_1`) via OHQC and `pk_2` via final FIPS 203 `ML-KEM.KeyGen_internal`, and outputs `pk` = `pk_1` || `pk_2`.
   - `ParsePublicKey*` and `Encaps*` validate both `pk_1` (rejecting non-zero unused high bits in the final byte of s) and `pk_2` (scanning all 256 * k 12-bit coefficients in constant time with zero early exit and rejecting any coefficient >= 3329).
2. **Causal Backbone Cloaking & Transcript-Bound Split-PRF Combiner**:
   - Encapsulation computes (`ct_1`, `ss_1`) under OHQC and (`ct_2`, `ss_2`) under ML-KEM, derives `mask_2` via `OrigamiDerive` under `"OHQC-OML-v1-CLOAK"` over (`ss_1`, `paramID` || `pkDigest` || `h_1`), cloaks `ct_2_cloaked` = `ct_2` ⊕ `mask_2`, hashes `h_2` via SHAKE256 under `"OHQC-OML-v1-CT2"`, and derives `ss` via `OrigamiDerive` under `"OHQC-OML-v1-COMB"` over (`ss_1` || `ss_2`, `paramID` || `pkDigest` || `h_1` || `h_2`).
   - Decapsulation executes 100% branchlessly on ciphertext content: `OHQC.Decaps` recovers `ss_1` via constant-time Soft-Margin GMD-RS decoding and Fujisaki-Okamoto re-encryption (or its constant-time implicit-rejection pseudorandom key on `ct_1` tamper), uncloaks `ct_2_hat` = `ct_2_cloaked` ⊕ `mask_2`, executes `ML-KEM.Decaps_internal` (with unconditional FO re-encryption and J(`z` || `ct_2_hat`) implicit rejection), and combines (`ss_1`, `ss_2`) with the full (`paramID`, `pkDigest`, `h_1`, `h_2`) transcript.
   - Modifying any bit of `ct_1` alters both `ss_1` and `h_1`, simultaneously scrambling `mask_2` (cascading into ML-KEM implicit rejection on `ct_2_hat`) and shifting the `"OHQC-OML-v1-COMB"` transcript context. Modifying any bit of `ct_2_cloaked` alters `h_2` and triggers ML-KEM implicit rejection without perturbing OHQC decoding.

---

## Hardware Acceleration

At package initialization, `ohqcoml` probes CPU capabilities (`cpu_amd64.go`, `cpu_arm64.go`), selects the highest supported tier, and synchronizes `ohqc.SetTier` in lockstep so both the OHQC code-based kernels and the ML-KEM / Keccak-f[1600] lattice kernels execute on the same tier:

| Tier | Architectures | Required ISA Extensions | Accelerated Hot Paths |
| :--- | :--- | :--- | :--- |
| **`avx512`** | Intel Ice Lake+, AMD Zen 4+ | AVX-512F/BW/DQ/VL + VPCLMULQDQ + GFNI | 512-bit ZMM `BaseMulAcc`, `Encode12`, `Decode12Check`, and XOR; 16-lane YMM Z_3329 NTT / InvNTT; 4-way ZMM SHAKE128x4 / SHAKE256x4 & `VPTERNLOGQ` Keccak-f[1600]; plus AVX-512 VPCLMULQDQ + GFNI Soft-Margin GMD-RS (`FHT128Decode` top-2 margins + `GMDRSDecodeCT`) + 16-word register-resident ZMM scatter + 8-way Origami-512 OHQC backbone |
| **`avx2`** | Intel Haswell+, AMD Zen 1+ | AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ | 16-lane YMM Shoup & Barrett NTT / InvNTT / `BaseMulAcc`, `Encode12`, `Decode12Check`, and XOR; 4-way YMM Keccak-f[1600]x4 (`SampleNTTx4` & fused `PRFCBD2x4`); BMI1 Keccak-f[1600]; plus AVX2 Soft-Margin GMD-RS (with opportunistic VEX `VPCLMULQDQ` / `VGF2P8MULB` when available) + 8-word register-resident YMM scatter OHQC backbone |
| **`pclmul`** | Intel Westmere+, AMD Bulldozer+ | SSE4.1 + PCLMULQDQ | 8-lane XMM Z_3329 polynomial kernels, 2-way XMM / 64-bit Keccak-f[1600], XMM XOR, plus SSE4.1 + PCLMULQDQ Soft-Margin GMD-RS + 4-word register-resident XMM scatter OHQC backbone |
| **`arm64`** | Apple Silicon, AWS Graviton, ARMv8-A+ | NEON (ASIMD) + PMULL (FEAT_PMULL) | 8-lane NEON `SQRDMULH` / `SQDMULH` Shoup & Barrett NTT / InvNTT / `BaseMulAcc`, register-resident NEON 1-way / 2-way Keccak-f[1600] (`SampleNTTx2` / `PRFCBD2x2`), NEON `Encode12` / `Decode12Check` / XOR, plus NEON + PMULL Soft-Margin GMD-RS + 9/10-stage coalesced monotone butterfly scatter OHQC backbone |
| **`purego`** | All architectures (x86, s390x, riscv64, wasm, ...) | Portable 64-bit Go | Division-free constant-time 64-bit Z_3329 modular reduction, NTT / InvNTT / `BaseMulAcc`, `Compress_d`, Keccak-f[1600], and portable 320-bit Floyd + Soft-Margin GMD-RS + 9/10-stage coalesced monotone butterfly scatter OHQC backbone |

> **Register and stack zeroization:** Hardware assembly routines run as `NOSPLIT` leaves that scrub any local spill slots, all touched SIMD vector registers (`PXOR` / `VPXOR` / `VPXORD`, executing `VZEROUPPER` strictly after vector register zeroing on x86-64; `VEOR` on ARM64), and scratch general-purpose registers before `RET`. Top-level KEM and standalone ML-KEM entrypoints bracket `//go:noinline` body functions with `preGrowSoftwareStack` (ensuring fresh goroutine stacks grow once prior to computing secret intermediates) and `wipeSoftwareStack` (matching `spBefore` and `spAfter`), while `omlScratchPool` zeroes active arenas prior to `sync.Pool.Put`. Verified by `TestFreshGoroutineStackNoSplitDuringWipe` and `TestFusedKernelsLeaveNoSecretInFrame` (`ohqc_oml_zeroize*_test.go`).

---

## Benchmarks

### 1. Intel Core i7-11700K (3.60 GHz, linux/amd64)

Single-goroutine latency in microseconds (µs/op; 0 allocs/op across `KeyGenDerandInto*`, `PublicKey*.EncapsDerand*`, and `ExpandedSecretKey*.Decaps*`):

| Operation | `purego` (µs) | `pclmul` (µs) | `avx2` (µs) | `avx512` (µs) | Speedup (`avx512` vs `purego`) |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **OHQC-OML-1 KeyGen** | 549.0 | 173.1 | 93.6 | **62.0** | 8.9x |
| **OHQC-OML-1 Encaps (`PublicKey1`)** | 1,064.7 | 339.7 | 212.6 | **152.7** | 7.0x |
| **OHQC-OML-1 Encaps (raw pk bytes)** | 1,140.2 | 417.8 | 256.1 | **182.8** | 6.2x |
| **OHQC-OML-1 Decaps (`ExpandedSecretKey1`)** | 3,103.2 | 718.1 | 379.0 | **295.6** | 10.5x |
| **OHQC-OML-1 DecapsFromSeed** | 3,623.7 | 905.5 | 490.9 | **364.4** | 9.9x |
| **OHQC-OML-3 KeyGen** | 1,325.4 | 314.4 | 173.0 | **112.8** | 11.7x |
| **OHQC-OML-3 Encaps (`PublicKey3`)** | 2,590.2 | 628.0 | 404.5 | **285.7** | 9.1x |
| **OHQC-OML-3 Encaps (raw pk bytes)** | 2,750.5 | 753.1 | 481.4 | **337.5** | 8.1x |
| **OHQC-OML-3 Decaps (`ExpandedSecretKey3`)** | 6,023.2 | 1,224.7 | 711.5 | **539.2** | 11.2x |
| **OHQC-OML-3 DecapsFromSeed** | 7,286.9 | 1,581.7 | 921.8 | **669.8** | 10.9x |
| **OHQC-OML-5 KeyGen** | 2,635.5 | 503.7 | 290.2 | **188.4** | 14.0x |
| **OHQC-OML-5 Encaps (`PublicKey5`)** | 5,292.6 | 1,016.1 | 671.1 | **486.6** | 10.9x |
| **OHQC-OML-5 Encaps (raw pk bytes)** | 5,565.9 | 1,192.8 | 783.1 | **551.3** | 10.1x |
| **OHQC-OML-5 Decaps (`ExpandedSecretKey5`)** | 17,480.9 | 2,428.8 | 1,223.3 | **906.8** | 19.3x |
| **OHQC-OML-5 DecapsFromSeed** | 20,283.5 | 2,999.9 | 1,571.1 | **1,141.3** | 17.8x |

> **Note on `avx2` sub-features (`OHQC_DISABLE_AVX2_SUBFEAT=1`):** On Rocket Lake (i7-11700K), default `avx2` utilizes VEX-encoded `VPCLMULQDQ` and `VGF2P8MULB` / `VGF2P8AFFINEINVQB` (GFNI) in the underlying `ohqc` backbone. With `OHQC_DISABLE_AVX2_SUBFEAT=1` (baseline Haswell/Skylake/Zen 1–3 AVX2 without VEX GFNI/VPCLMULQDQ), `ohqc-oml` `avx2` measures `KeyGen` 95.9 / 176.4 / 284.6 µs, `Encaps` (`PublicKey*`) 210.2 / 397.8 / 660.2 µs, `Encaps` (raw) 254.4 / 477.0 / 768.9 µs, `Decaps` 518.2 / 881.0 / 1,864.0 µs, and `DecapsFromSeed` 631.4 / 1,098.4 / 2,216.6 µs.

### 2. AWS Graviton4 Neoverse-V2 (c8g.4xlarge, linux/arm64)

Single-goroutine latency in microseconds (µs/op; 0 allocs/op across `KeyGenDerandInto*`, `PublicKey*.EncapsDerand*`, and `ExpandedSecretKey*.Decaps*`):

| Operation | `purego` (µs) | `arm64` NEON + PMULL (µs) | Speedup (`arm64` vs `purego`) |
| :--- | ---: | ---: | :---: |
| **OHQC-OML-1 KeyGen** | 552.4 | **158.8** | 3.5x |
| **OHQC-OML-1 Encaps (`PublicKey1`)** | 1,048.5 | **324.6** | 3.2x |
| **OHQC-OML-1 Encaps (raw pk bytes)** | 1,120.4 | **384.8** | 2.9x |
| **OHQC-OML-1 Decaps (`ExpandedSecretKey1`)** | 3,232.4 | **774.9** | 4.2x |
| **OHQC-OML-1 DecapsFromSeed** | 3,806.9 | **968.6** | 3.9x |
| **OHQC-OML-3 KeyGen** | 1,372.1 | **281.3** | 4.9x |
| **OHQC-OML-3 Encaps (`PublicKey3`)** | 2,670.1 | **568.6** | 4.7x |
| **OHQC-OML-3 Encaps (raw pk bytes)** | 2,800.6 | **706.6** | 4.0x |
| **OHQC-OML-3 Decaps (`ExpandedSecretKey3`)** | 6,306.8 | **1,308.9** | 4.8x |
| **OHQC-OML-3 DecapsFromSeed** | 7,723.3 | **1,596.7** | 4.8x |
| **OHQC-OML-5 KeyGen** | 2,830.5 | **438.2** | 6.5x |
| **OHQC-OML-5 Encaps (`PublicKey5`)** | 5,622.9 | **916.6** | 6.1x |
| **OHQC-OML-5 Encaps (raw pk bytes)** | 5,807.9 | **1,158.7** | 5.0x |
| **OHQC-OML-5 Decaps (`ExpandedSecretKey5`)** | 19,306.7 | **2,624.7** | 7.4x |
| **OHQC-OML-5 DecapsFromSeed** | 22,209.1 | **3,234.6** | 6.9x |

Adding the interlocked ML-KEM-{768,1024} rung, Origami-512 ciphertext cloaking, and transcript-bound `OrigamiDerive` combiner adds ~9–13 µs (+9.0..+13.0 µs on `KeyGen`) and ~43–54 µs (+43.3..+54.2 µs on `Decaps`) on `avx512` over standalone Go `ohqc` (~6–14 µs on `KeyGen` and ~21–42 µs on `Decaps` in C99 `libohqc` -> `libohqc_oml`) for full dual-assumption code-based + module-lattice IND-CCA2 security.

---

## Security Scope & Physical Side-Channel Note

- **Dual-Assumption Hybrid IND-CCA2 Bound**: OHQC-OML binds the full public key (`pk_1`, `pk_2`) and both ciphertext components (`ct_1`, `ct_2_cloaked`) into the split-PRF combiner `OrigamiDerive` under `"OHQC-OML-v1-COMB"` ([Giacon, Heuer, Poettering, PKC 2018](https://eprint.iacr.org/2018/024); [Bindel et al., PQCrypto 2019](https://eprint.iacr.org/2018/903)). Confidentiality holds whenever either hardened OHQC (QCSD at elevated weights 73 / 76, 76; 109 / 116, 116; 141 / 152, 152 + `OrigamiDerive`) or ML-KEM (Module-LWE + FIPS 202) retains IND-CCA2 security.
- **Scope of `ct_2` Cloaking**: `OrigamiDerive` under `"OHQC-OML-v1-CLOAK"` hides the ML-KEM ciphertext `ct_2` at zero byte overhead from passive and active observers who have not compromised `ss_1` (note that `pk_2` remains transmitted in the composite public key `pk` = `pk_1` || `pk_2`).
- **Physical Power / EM Side Channels**: Constant-time software execution, division-free modular arithmetic and 320-bit fixed-weight sampling, zero secret-indexed memory lookups in Soft-Margin GMD-RS decoding, and unconditional Fujisaki-Okamoto re-encryption defend against remote and co-resident software timing/cache observers, but do not by themselves defeat physical differential power or electromagnetic (DPA/EMA) side-channel attacks on unmasked code-based or lattice decoders, which require hardware countermeasures or higher-order masking.

---

## Cryptanalytic & Algebraic Verification Suite (`analysis/`)

[`analysis/README.md`](analysis/README.md) provides reproducible verification tools validating the security, failure-rate, and algebraic properties of OHQC-OML:
- **Dual-Strand QROM IND-CCA2 Survival Bounds**: Evaluates hybrid split-PRF combiner bounds across OHQC-OML-1, OHQC-OML-3, and OHQC-OML-5 under unrestricted O(1) lattice uSVP and code ISD oracles (standalone code-backbone survival: 144.3 / 214.7 / 277.7 bits MAGE-Stern, 146.5 / 216.2 / 279.4 bits KEM-BJMM, 146.7 / 218.1 / 281.7 bits MAGE-Stern Key-Recovery, 147.8 / 218.9 / 282.4 bits 2L-BJMM Key-Recovery, and 81.6 / 118.1 / 150.7 bits KT17 quantum walk; standalone lattice survival: 184 / 167 bits ML-KEM-768 and 256 / 232 bits ML-KEM-1024).
- **Decryption Failure Rate (DFR) Isolation & 320-Bit Floyd Sampler Bounds**: Verifies certified Model 2 Soft-Margin GMD-RS failure upper bounds under elevated OHQC-{1,3,5} weights (<= 2^-138.52 / <= 2^-204.57 / <= 2^-263.31), 320-bit division-free Floyd fixed-weight sampler total-variation bounds (<= 2^-299.61 single-vector, <= 2^-298.02 joint 3-vector, < 2^-296), standalone ML-KEM discrete convolution DFR (2^-164.81 / 2^-174.76), and zero cross-strand reaction leakage under independent dual-FO implicit rejection.
- **Origami-512 Cloaking Indistinguishability, Ring Intervals, & Wire Efficiency**: Audits `ct_2_cloaked` bit/byte uniformity, first-order non-affinity, avalanche diffusion, exhaustive 16-bit signed Seiler/Barrett 7-layer NTT intervals, and zero-byte cloaking overhead across categories.
- **Canonical KAT Reproduction**: Cross-verifies all 10 standalone ML-KEM-{768,1024} and 15 OHQC-OML-{1,3,5} canonical test vectors via an independent pure-Python reference implementation and `TestCanonicalKAT`.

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
OHQC_OML_FORCE_TIER=avx2 OHQC_DISABLE_AVX2_SUBFEAT=1 go test -v -count=1 ./...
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
OHQC_OML_FORCE_TIER=avx2 OHQC_DISABLE_AVX2_SUBFEAT=1 go test -run=^none -bench=. -benchtime=500ms .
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
   Federal Information Processing Standards Publication 203 (FIPS 203), August 2024, [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203).

2. **Hamming Quasi-Cyclic (HQC): A Code-Based Key Encapsulation Mechanism**
   Carlos Aguilar Melchor, Nicolas Aragon, Slim Bettaieb, Loic Bidoux, Olivier Blazy, Jean-Christophe Deneuville, Philippe Gaborit, Edoardo Persichetti, Gilles Zemor, Jurjen Bos.
   IEEE Transactions on Information Theory, vol. 64, no. 5, 2018, and NIST Post-Quantum Cryptography Standardization Selection (2025).

3. **Generalized Minimum Distance Decoding & Refined HQC DFR Analysis**
   G. David Forney Jr., IEEE Transactions on Information Theory, vol. 12, no. 2, pp. 125–131, 1966; and Sebastian Bitzer, Jean-Christophe Deneuville, Emma Munisamy, Bharath Purtipli, Stefan Ritterhoff, Antonia Wachter-Zeh, HQC Beyond the Standard: Ciphertext Compression and Refined DFR Analysis, Advances in Cryptology — EUROCRYPT 2026, [IACR ePrint 2025/2259](https://eprint.iacr.org/2025/2259).

4. **KEM Combiners**
   Federico Giacon, Felix Heuer, Bertram Poettering.
   Public-Key Cryptography (PKC 2018), Part I, LNCS vol. 10769, pp. 190–218, [IACR ePrint 2018/024](https://eprint.iacr.org/2018/024); and Nina Bindel, Jacqueline Brendel, Marc Fischlin, Brian Goncalves, Douglas Stebila, Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange, PQCrypto 2019, [IACR ePrint 2018/903](https://eprint.iacr.org/2018/903).

5. **A Modular Analysis of the Fujisaki-Okamoto Transformation**
   Dennis Hofheinz, Kathrin Hovelmanns, Eike Kiltz.
   Theory of Cryptography Conference (TCC 2017), Part I, LNCS vol. 10677, pp. 341–371, [IACR ePrint 2017/604](https://eprint.iacr.org/2017/604).

6. **SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions**
   National Institute of Standards and Technology (NIST).
   Federal Information Processing Standards Publication 202 (FIPS 202), August 2015, [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202).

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
