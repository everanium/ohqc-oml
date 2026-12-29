// Package ohqcoml implements the OHQC-OML hybrid post-quantum key encapsulation
// mechanism (OHQC-OML-1, OHQC-OML-3, OHQC-OML-5), interlocking an
// asymmetrically and symmetrically hardened OHQC quasi-cyclic syndrome-decoding
// backbone over GF(2)[X]/(X^n - 1) with an Origami-512-cloaked NIST FIPS 203
// Module-LWE rung (ML-KEM-768 / ML-KEM-1024) over Z_3329[X]/(X^256 + 1) and a
// transcript-bound dual-stream OrigamiDerive split-PRF combiner at zero
// wire-byte overhead.
//
// The primary OHQC-{1,3,5} code-based strand pairs elevated Hamming weights
// (73 / 76, 76; 109 / 116, 116; 141 / 152, 152) over primitive prime degrees
// n in {17669, 35851, 57637} with a 320-bit division-free constant-time Robert
// Floyd fixed-weight sampler (40 bytes per coordinate, zero hardware integer
// divisions, single-vector statistical distance <= 2^-299.61 < 2^-296, joint
// 3-vector distance <= 2^-298.02), a constant-time coset-equivariant
// Soft-Margin GMD-RS concatenated decoder (certified Model 2 DFR <= 2^-138.52,
// <= 2^-204.57, and <= 2^-263.31), and Origami-512 / OrigamiAONT symmetric
// hardening. All primitives execute in constant time with respect to secret
// inputs and scrub temporary stack buffers, pooled scratch arenas, SIMD vector
// registers, and scratch general-purpose registers before returning.
//
// # Parameter Sets
//
// The package provides three NIST security categories:
//
//   - OHQC-OML-1 (Category 1, OHQC-1 [n=17669, weights 73/76,76, DFR <= 2^-138.52] + cloaked ML-KEM-768):
//     3,425 B public key, 5,521 B ciphertext, 96 B secret seed, 32 B shared secret.
//   - OHQC-OML-3 (Category 3, OHQC-3 [n=35851, weights 109/116,116, DFR <= 2^-204.57] + cloaked ML-KEM-1024):
//     6,082 B public key, 10,546 B ciphertext, 96 B secret seed, 32 B shared secret.
//   - OHQC-OML-5 (Category 5, OHQC-5 [n=57637, weights 141/152,152, DFR <= 2^-263.31] + cloaked ML-KEM-1024):
//     8,805 B public key, 15,989 B ciphertext, 96 B secret seed, 32 B shared secret.
//
// # Hardware Acceleration and Runtime Dispatch
//
// At package initialization, the highest supported instruction-set tier is
// selected automatically and synchronized in lockstep with the underlying
// ohqc backbone package:
//
//   - x86-64 (amd64): [TierAVX512] ("avx512"), [TierAVX2] ("avx2"),
//     [TierPCLMUL] ("pclmul"), or [TierPureGo] ("purego").
//   - ARM64 (arm64): [TierARM64] ("arm64") or [TierPureGo] ("purego").
//   - Other architectures: portable constant-time 64-bit [TierPureGo] ("purego").
//
// Use [Tier], [TierCode], [AvailableTiers], [SetTier], [SetTierCode], or the
// OHQC_OML_FORCE_TIER / OHQC_OML_TIER / OHQC_FORCE_TIER / OHQC_TIER
// environment variables to inspect or override the active tier at runtime.
package ohqcoml
