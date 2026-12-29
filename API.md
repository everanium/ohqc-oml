## Public API Reference (`github.com/everanium/ohqc-oml`)

Complete reference for all exported constants, types, errors, methods, and functions in package `ohqcoml` ([`constants.go`](constants.go), [`cpu.go`](cpu.go), [`ohqc_oml.go`](ohqc_oml.go)).
For architectural details, cryptographic design, algebraic verification, and benchmarks, see [`README.md`](README.md) and [`analysis/README.md`](analysis/README.md).
Companion C99 + Assembly + PQClean + SUPERCOP reference library: **[everanium/ohqc-oml-c](https://github.com/everanium/ohqc-oml-c)**.

---

## Table of Contents

1. [Types and Constants](#1-types-and-constants)
2. [Runtime Dispatch, Self-Test, and Memory Zeroization](#2-runtime-dispatch-self-test-and-memory-zeroization)
3. [Strongly-Typed KEM API (OHQC-OML-1, OHQC-OML-3, OHQC-OML-5)](#3-strongly-typed-kem-api-ohqc-oml-1-ohqc-oml-3-ohqc-oml-5)
4. [Polymorphic `ParamSet` KEM API](#4-polymorphic-paramset-kem-api)
5. [Standalone NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 Helpers](#5-standalone-nist-fips-203-ml-kem-768-and-ml-kem-1024-helpers)
6. [Errors](#6-errors)
7. [Zeroization & Stack Hygiene Guarantees](#7-zeroization--stack-hygiene-guarantees)
8. [Usage Examples](#8-usage-examples)

---

### 1. Types and Constants

#### 1.1 Execution Tier Type and Constants (`cpu.go`)

`type TierID int` identifies a hardware or software execution tier returned by `TierCode()` and accepted by `SetTierCode(id TierID)`.

| Constant | Type | Value | Tier Name (`Tier()`) | Accepted Aliases (`SetTier`) | Required ISA Extensions |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `TierAuto` | `TierID` | 0 | (auto-select) | `"auto"` | Selects the highest supported hardware tier at initialization |
| `TierPureGo` | `TierID` | 1 | `"purego"` | `"purego"`, `"purec"`, `"scalar"`, `"gpr"` | Portable constant-time 64-bit software implementation (all architectures) |
| `TierPCLMUL` | `TierID` | 2 | `"pclmul"` | `"pclmul"`, `"sse41"` | x86-64 SSE4.1 + PCLMULQDQ (128-bit XMM) |
| `TierAVX2` | `TierID` | 3 | `"avx2"` | `"avx2"`, `"vex"`, `"vpclmulavx2"` | x86-64 AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ + OS XSAVE YMM |
| `TierAVX512` | `TierID` | 4 | `"avx512"` | `"avx512"` | x86-64 AVX-512F + AVX-512BW + AVX-512DQ + AVX-512VL + VPCLMULQDQ + GFNI + OS XSAVE ZMM |
| `TierARM64` | `TierID` | 5 | `"arm64"` | `"arm64"`, `"neon"`, `"pmull"`, `"sve"`, `"sve2"` | ARM64 NEON (ASIMD) + PMULL (FEAT_PMULL) |
| `TierARMCrypto` | `TierID` | 5 | `"arm64"` | — | Alias for `TierARM64` |

#### 1.2 Version and KEM Byte-Size Constants (`constants.go`)

| Constant | Value | Description |
| :--- | :---: | :--- |
| `Version` | `"0.2.1"` | Semantic version string of `ohqc-oml` |
| `VersionMajor` | `0` | Major version number |
| `VersionMinor` | `2` | Minor version number |
| `VersionPatch` | `1` | Patch version number |
| `SecretKeySeedSize` | 96 | 768-bit composite secret key seed size (`dk_1` [32] \|\| `d` [32] \|\| `z` [32]) in bytes across all parameter sets |
| `SharedSecretSize` | 32 | 256-bit KEM shared secret size (`ss`) in bytes across all parameter sets |
| `OHQCOML1PublicKeySize` | 3425 | Serialized public key size for OHQC-OML-1 (`pk_1` [2241] \|\| `pk_2` [1184]; 0 B wire overhead) |
| `OHQCOML1CiphertextSize` | 5521 | Serialized ciphertext size for OHQC-OML-1 (`ct_1` [4433] \|\| `ct_2_cloaked` [1088]; 0 B wire overhead) |
| `OHQCOML1CoinsSize` | 64 | Derandomized encapsulation coins length for OHQC-OML-1 (`coins_1` [32] \|\| `coins_2` [32]) |
| `OHQCOML3PublicKeySize` | 6082 | Serialized public key size for OHQC-OML-3 (`pk_1` [4514] \|\| `pk_2` [1568]; 0 B wire overhead) |
| `OHQCOML3CiphertextSize` | 10546 | Serialized ciphertext size for OHQC-OML-3 (`ct_1` [8978] \|\| `ct_2_cloaked` [1568]; 0 B wire overhead) |
| `OHQCOML3CoinsSize` | 72 | Derandomized encapsulation coins length for OHQC-OML-3 (`coins_1` [40] \|\| `coins_2` [32]) |
| `OHQCOML5PublicKeySize` | 8805 | Serialized public key size for OHQC-OML-5 (`pk_1` [7237] \|\| `pk_2` [1568]; 0 B wire overhead) |
| `OHQCOML5CiphertextSize` | 15989 | Serialized ciphertext size for OHQC-OML-5 (`ct_1` [14421] \|\| `ct_2_cloaked` [1568]; 0 B wire overhead) |
| `OHQCOML5CoinsSize` | 80 | Derandomized encapsulation coins length for OHQC-OML-5 (`coins_1` [48] \|\| `coins_2` [32]) |
| `MLKEMSeedSize` | 64 | Compact NIST FIPS 203 decapsulation seed size (`d` [32] \|\| `z` [32]) in bytes |
| `MLKEMMessageSize` | 32 | NIST FIPS 203 encapsulation message `m` size in bytes |
| `MLKEMSharedSecretSize` | 32 | NIST FIPS 203 shared secret `K` size in bytes |
| `MLKEM768PublicKeySize` | 1184 | NIST FIPS 203 ML-KEM-768 encapsulation key size (384 * 3 + 32) in bytes |
| `MLKEM768CiphertextSize` | 1088 | NIST FIPS 203 ML-KEM-768 ciphertext size (32 * (10 * 3 + 4)) in bytes |
| `MLKEM1024PublicKeySize` | 1568 | NIST FIPS 203 ML-KEM-1024 encapsulation key size (384 * 4 + 32) in bytes |
| `MLKEM1024CiphertextSize` | 1568 | NIST FIPS 203 ML-KEM-1024 ciphertext size (32 * (11 * 4 + 5)) in bytes |

#### 1.3 Parameter Set Identifier (`ohqc_oml.go`)

`type ParamSet uint8` enumerates the three OHQC-OML security categories, each pairing an asymmetrically and symmetrically hardened OHQC-{1,3,5} code-based backbone (320-bit division-free Floyd fixed-weight sampler with per-vector TV <= 2^-299.61, constant-time coset-equivariant Soft-Margin GMD-RS concatenated decoder, and Origami-512 / `OrigamiAONT` hardening) with an Origami-512-cloaked NIST FIPS 203 Module-LWE rung at zero wire-size increase:
- `OHQCOML1` (`ParamSet` = 1, `"OHQC-OML-1"`, NIST Category 1): OHQC-1 (n = 17,669, weights 73 / 76, 76, certified Model 2 DFR <= 2^-138.52) + cloaked ML-KEM-768 (DFR 2^-164.81)
- `OHQCOML3` (`ParamSet` = 3, `"OHQC-OML-3"`, NIST Category 3): OHQC-3 (n = 35,851, weights 109 / 116, 116, certified Model 2 DFR <= 2^-204.57) + cloaked ML-KEM-1024 (DFR 2^-174.76)
- `OHQCOML5` (`ParamSet` = 5, `"OHQC-OML-5"`, NIST Category 5): OHQC-5 (n = 57,637, weights 141 / 152, 152, certified Model 2 DFR <= 2^-263.31) + cloaked ML-KEM-1024 (DFR 2^-174.76)

Methods on `ParamSet`:
- `(ps ParamSet) Valid() bool`
- `(ps ParamSet) String() string`
- `(ps ParamSet) PublicKeySize() int`
- `(ps ParamSet) CiphertextSize() int`
- `(ps ParamSet) CoinsSize() int`
- `(ps ParamSet) SecretKeySeedSize() int`
- `(ps ParamSet) SharedSecretSize() int`

---

### 2. Runtime Dispatch, Self-Test, and Memory Zeroization

Runtime CPU tier introspection/override, Known-Answer Self-Test (CAST), and DSE-resistant buffer scrubbing ([`cpu.go`](cpu.go), [`ohqc_oml.go`](ohqc_oml.go)). Tier updates synchronize `ohqcoml` and the underlying `ohqc` package in lockstep.

| Function Signature | Return Type | Description |
| :--- | :---: | :--- |
| `Tier() string` | `string` | Active dispatch tier name: `"avx512"`, `"avx2"`, `"pclmul"`, `"arm64"`, or `"purego"` |
| `TierCode() TierID` | `TierID` | Active dispatch tier identifier (`TierPureGo`..`TierARM64`) |
| `AvailableTiers() []string` | `[]string` | Ordered slice of execution tier names supported on the current CPU (always begins with `"purego"`) |
| `SetTier(name string) error` | `error` | Overrides the active tier by canonical name or alias and updates `ohqc.SetTier` in lockstep; also configurable at startup via `OHQC_OML_FORCE_TIER`, `OHQC_OML_TIER`, `OHQC_FORCE_TIER`, or `OHQC_TIER` |
| `SetTierCode(id TierID) error` | `error` | Overrides the active tier by `TierID` (`TierAuto`..`TierARM64`) and updates `ohqc` in lockstep |
| `UseHardwareAcceleration() bool` | `bool` | Reports whether hardware SIMD / carry-less multiplication acceleration is available and currently active |
| `SelfTest() error` | `error` | Executes a deterministic Known-Answer Self-Test across `ohqc.SelfTest()`, standalone ML-KEM-768 KAT #0, and an OHQC-OML-1 KEM roundtrip |
| `Zeroize(b []byte)` | — | Overwrites `b` with zeros and prevents dead-store elimination via `clear` and `runtime.KeepAlive` |

---

### 3. Strongly-Typed KEM API (OHQC-OML-1, OHQC-OML-3, OHQC-OML-5)

Compile-time sized types and functions for high-throughput, goroutine-safe key generation, encapsulation, and decapsulation ([`ohqc_oml.go`](ohqc_oml.go)). `PublicKey{1,3,5}` caches the parsed `*ohqc.PublicKey{1,3,5}`, unpacked `t_hat`, pre-expanded transposed matrix `A_hat^T`, SHA3-256 hash of `pk_2`, and composite `pkDigest`, eliminating SHAKE128 matrix re-expansion on repeated encapsulations. `ExpandedSecretKey{1,3,5}` caches `*ohqc.ExpandedSecretKey{1,3,5}`, `PublicKey{1,3,5}`, `s_hat`, and `z` protected by a `sync.RWMutex` for concurrent `Decaps` and race-free `Close()`.

#### 3.1 OHQC-OML-1 Functions and Methods

| Signature | Description |
| :--- | :--- |
| `KeyGen1() (pk [3425]byte, dkSeed [96]byte, err error)` | Generates a fresh OHQC-OML-1 keypair from `crypto/rand` |
| `KeyGenDerand1(seed *[96]byte) (pk [3425]byte, dkSeed [96]byte)` | Deterministically generates an OHQC-OML-1 keypair from `seed` |
| `KeyGenDerandInto1(pkOut *[3425]byte, dkSeedOut *[96]byte, seed *[96]byte)` | Zero-allocation, zero-return-copy deterministic key generation directly into caller pointers |
| `ParsePublicKey1(pkBytes []byte) (*PublicKey1, error)` | Parses `pkBytes`, enforcing both OHQC-1 unused high-bit canonicality (`0xE0`) and FIPS 203 Section 7.2 constant-time < 3329 modulus canonicality |
| `(*PublicKey1) Bytes() []byte` | Returns a copy of the serialized 3,425-byte public key |
| `(*PublicKey1) Encaps() (ct [5521]byte, ss [32]byte, err error)` | Samples fresh coins from `crypto/rand` and encapsulates a 32-byte shared secret |
| `(*PublicKey1) EncapsDerand(coins *[64]byte) (ct [5521]byte, ss [32]byte)` | Deterministically encapsulates under `coins` (0 allocs/op) |
| `(*PublicKey1) EncapsDerandInto(ctOut *[5521]byte, ssOut *[32]byte, coins *[64]byte)` | Zero-return-copy deterministic encapsulation directly into caller pointers (0 allocs/op) |
| `ExpandSecretKey1(dkSeed *[96]byte) *ExpandedSecretKey1` | Expands a 96-byte `dkSeed` into an in-memory `ExpandedSecretKey1` |
| `(*ExpandedSecretKey1) PublicKey() *PublicKey1` | Returns a copy of the associated `PublicKey1` |
| `(*ExpandedSecretKey1) PublicKeyBytes() []byte` | Returns a copy of the serialized 3,425-byte public key |
| `(*ExpandedSecretKey1) Decaps(ct []byte) (ss [32]byte, err error)` | Constant-time CCA2 decapsulation with implicit rejection (0 allocs/op) |
| `(*ExpandedSecretKey1) DecapsInto(ssOut *[32]byte, ct []byte) error` | Zero-return-copy constant-time decapsulation directly into `ssOut` (0 allocs/op) |
| `(*ExpandedSecretKey1) Close()` | Scrubs all secret polynomial and seed fields in place; subsequent `Decaps` return `ErrClosed` |
| `DecapsFromSeed1(dkSeed *[96]byte, ct []byte) (ss [32]byte, err error)` | Single-pass OHQC + ML-KEM seed expansion, decapsulation, and immediate `Close()` zeroization |
| `DecapsFromSeedInto1(ssOut *[32]byte, dkSeed *[96]byte, ct []byte) error` | Zero-return-copy single-pass seed decapsulation directly into `ssOut` |

#### 3.2 OHQC-OML-3 and OHQC-OML-5 Functions and Methods

OHQC-OML-3 and OHQC-OML-5 provide symmetric types and functions with their respective compile-time array sizes:
- **OHQC-OML-3** (`pk [6082]byte`, `ct [10546]byte`, `coins [72]byte`, `dkSeed [96]byte`):
  `PublicKey3`, `ExpandedSecretKey3`, `KeyGen3`, `KeyGenDerand3`, `KeyGenDerandInto3`, `ParsePublicKey3`, `ExpandSecretKey3`, `DecapsFromSeed3`, `DecapsFromSeedInto3`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.
- **OHQC-OML-5** (`pk [8805]byte`, `ct [15989]byte`, `coins [80]byte`, `dkSeed [96]byte`):
  `PublicKey5`, `ExpandedSecretKey5`, `KeyGen5`, `KeyGenDerand5`, `KeyGenDerandInto5`, `ParsePublicKey5`, `ExpandSecretKey5`, `DecapsFromSeed5`, `DecapsFromSeedInto5`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.

---

### 4. Polymorphic `ParamSet` KEM API

Slice-oriented wrappers dispatching across `OHQCOML1`, `OHQCOML3`, and `OHQCOML5`:

| Signature | Description |
| :--- | :--- |
| `KeyGen(ps ParamSet) (pk, dkSeed []byte, err error)` | Generates a fresh keypair for `ps` |
| `KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error)` | Deterministic key generation from a 96-byte `seed` |
| `ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error)` | Parses and dual-canonicality-validates `pkBytes` (`pk_1` unused high bits and `pk_2` < 3329 modulus check) |
| `(*PublicKey) ParamSet() ParamSet` | Returns `OHQCOML1`, `OHQCOML3`, or `OHQCOML5` |
| `(*PublicKey) Bytes() []byte` | Returns a copy of the serialized public key |
| `(*PublicKey) Encaps() (ct, ss []byte, err error)` | Randomized encapsulation on a parsed `*PublicKey` |
| `(*PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error)` | Deterministic encapsulation on a parsed `*PublicKey` |
| `ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error)` | Expands a 96-byte `dkSeed` for `ps` |
| `(*ExpandedSecretKey) ParamSet() ParamSet` | Returns `OHQCOML1`, `OHQCOML3`, or `OHQCOML5` |
| `(*ExpandedSecretKey) PublicKey() *PublicKey` | Returns the associated `*PublicKey` |
| `(*ExpandedSecretKey) Decaps(ct []byte) (ss []byte, err error)` | Constant-time CCA2 decapsulation with implicit rejection |
| `(*ExpandedSecretKey) Close()` | Scrubs all secret key material in place |
| `Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error)` | One-shot public-key parse + randomized encapsulation |
| `EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error)` | One-shot public-key parse + deterministic encapsulation |
| `DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error)` | One-shot secret-seed expansion, decapsulation, and zeroization |

---

### 5. Standalone NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 Helpers

Exported deterministic helpers implementing the final August 2024 NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 internal operations for cross-implementation Known-Answer Testing and standard-library interoperability verification ([`ohqc_oml.go`](ohqc_oml.go)):

| Function Signature | Parameter Set | Description |
| :--- | :---: | :--- |
| `MLKEM768KeyGenDerand(seed *[64]byte) (ek [1184]byte)` | ML-KEM-768 | Generates an 1,184-byte encapsulation key from `seed` (`d` [32] \|\| `z` [32], G(`d` \|\| `0x03`)) |
| `MLKEM768EncapsDerand(ek []byte, m *[32]byte) (ct [1088]byte, ss [32]byte, err error)` | ML-KEM-768 | Validates `ek` (< 3329 modulus check) and deterministically encapsulates `m` |
| `MLKEM768DecapsSeed(seed *[64]byte, ct []byte) (ss [32]byte, err error)` | ML-KEM-768 | Constant-time FO decapsulation with J(`z` \|\| `ct`) implicit rejection |
| `MLKEM1024KeyGenDerand(seed *[64]byte) (ek [1568]byte)` | ML-KEM-1024 | Generates a 1,568-byte encapsulation key from `seed` (`d` [32] \|\| `z` [32], G(`d` \|\| `0x04`)) |
| `MLKEM1024EncapsDerand(ek []byte, m *[32]byte) (ct [1568]byte, ss [32]byte, err error)` | ML-KEM-1024 | Validates `ek` (< 3329 modulus check) and deterministically encapsulates `m` |
| `MLKEM1024DecapsSeed(seed *[64]byte, ct []byte) (ss [32]byte, err error)` | ML-KEM-1024 | Constant-time FO decapsulation with J(`z` \|\| `ct`) implicit rejection |

---

### 6. Errors

| Error Variable | Trigger Condition |
| :--- | :--- |
| `ErrInvalidParamSet` | Unknown `ParamSet` value passed to polymorphic KEM functions |
| `ErrInvalidPublicKey` | Public key byte slice has wrong length, non-zero unused high bits in the final byte of `pk_1`, or any 12-bit coefficient >= 3329 in `pk_2` |
| `ErrInvalidSeedLength` | Secret seed (not 96 B) or encapsulation coins (not 64, 72, or 80 B) has wrong length |
| `ErrInvalidCiphertext` | Ciphertext byte slice length does not match `OHQCOML{1,3,5}CiphertextSize` or `MLKEM{768,1024}CiphertextSize` (content tampers never return an error; they trigger constant-time implicit rejection) |
| `ErrClosed` | `Decaps` or `DecapsInto` invoked on an `ExpandedSecretKey*` after `Close()` |

---

### 7. Zeroization & Stack Hygiene Guarantees

1. **Zero-Allocation Value-Struct FIPS 202 Sponges:** All internal SHA3-256, SHA3-512, SHAKE128, and SHAKE256 calls run on stack-allocated value structs scrubbed via `clear` + `runtime.KeepAlive`, avoiding external `sha3` heap-escape copies.
2. **Pooled Scratch Arenas (0 allocs/op Hot Paths):** `omlScratchPool` reuses polynomial, matrix, ciphertext, mask, and combiner buffers across calls (while `ohqc` pools its 320-bit Floyd stream and Soft-Margin GMD-RS scratch buffers) and zeroes the active arena prior to `sync.Pool.Put`.
3. **Pre-Grown Sibling Stack-Frame & Tier-Aware SIMD/GPR Scrubbing:** Every top-level composite KEM and standalone ML-KEM entrypoint brackets its `//go:noinline` body helper with `preGrowSoftwareStack` (forcing fresh goroutines to grow their stacks before computing secret intermediates) and `wipeSoftwareStack` (scrubbing callee stack frames, argument-register spill slots, full-width active-tier SIMD/opmask registers, and architectural scratch registers on the same stack allocation without mid-wipe splits).
4. **Concurrency-Safe `Close()`:** `ExpandedSecretKey{1,3,5}.Close()` acquires an exclusive write lock, closes the inner `*ohqc.ExpandedSecretKey{1,3,5}`, zeroes `sHat` and `z` in place, and marks the handle closed.
5. **Canary-Verified Residue & Stack-Stability Tests:** `TestFreshGoroutineStackNoSplitDuringWipe` verifies equal pre/post stack pointers (`spBefore` and `spAfter`) on fresh goroutines across all top-level KEM entrypoints, and `TestFusedKernelsLeaveNoSecretInFrame` (`ohqc_oml_zeroize*_test.go`) verifies full-width `[288]uint64` SIMD (`X0..X15`, `Y0..Y15`, `Z0..Z31`, `V0..V31`), GPR, and stack canary controls (including `NegativeControl_YMMUpper` and `NegativeControl_ZMM27`) across all execution tiers and individual assembly kernels.

---

### 8. Usage Examples

```go
package main

import (
	"bytes"
	"fmt"

	"github.com/everanium/ohqc-oml"
)

func main() {
	if err := ohqcoml.SelfTest(); err != nil {
		panic(err)
	}

	// Polymorphic ParamSet API across OHQC-OML-1, OHQC-OML-3, and OHQC-OML-5
	for _, ps := range []ohqcoml.ParamSet{ohqcoml.OHQCOML1, ohqcoml.OHQCOML3, ohqcoml.OHQCOML5} {
		pkBytes, dkSeed, err := ohqcoml.KeyGen(ps)
		if err != nil {
			panic(err)
		}
		sk, err := ohqcoml.ExpandSecretKey(ps, dkSeed)
		if err != nil {
			panic(err)
		}
		ohqcoml.Zeroize(dkSeed)

		ct, ssEnc, err := ohqcoml.Encaps(ps, pkBytes)
		if err != nil {
			panic(err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s: ok=%v pk=%dB ct=%dB\n", ps, bytes.Equal(ssEnc, ssDec), len(pkBytes), len(ct))

		ohqcoml.Zeroize(ssEnc)
		ohqcoml.Zeroize(ssDec)
		sk.Close()
	}
}
```
