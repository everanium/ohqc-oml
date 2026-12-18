#!/usr/bin/env python3
"""Reduced-round differential, linear, rotational-XOR, boomerang, integral,
and exact 16-round word-activity cryptanalysis of the 512-bit Origami-512
permutation.

Scope note: QROM IND-CCA2 security reductions of OHQC and OHQC-OML anchor
strictly to SHAKE256 and place zero cryptographic hardness assumptions on
Origami-512. This suite provides a deterministic defense-in-depth structural
and statistical audit across R = 1..16 rounds:
  1. Reduced-round 512 x 512 Strict Avalanche Criterion (SAC) matrices across
     R = 1..6 against two structural ablations (no BitRev64/folds; pure
     T-function + XOR butterfly).
  2. Targeted differentials at LSB-0, MSB-63, Fold1D reflection threshold
     (tau_1d - 1 vs tau_1d), and PairHyperplaneCrease threshold
     (tau_pair - 1 vs tau_pair), plus 130,816-pair Bit-Independence Criterion
     (BIC) across R = 1..5.
  3. Rotational-XOR (RX) symmetry breaking at R = 1 (against an uncreased
     pure-ARX control), boomerang quartet return, cross-constant forward-
     backward turnaround C_R(x) = P2_R^-1(P1_R(x)), and higher-order Lambda-set
     integral zero-sums (dimensions d in {4, 8, 12}).
  4. Exhaustive 1-step ARX word-activity hull oracle check (7 / 16 realizable
     tuples, 0 gap), scaled w = 8 single-lane S-unit exact DDT/LAT spectrum
     (documenting the 2-bit affine LSB property of TStep on isolated lanes and
     its destruction across coupled rounds), and exact 255-state Tropical
     dynamic-programming lower bounds on active 64-bit S-units and ADD64 gates
     for R = 1..16 (differential, linear dual, and boomerang splits under both
     free-crease and coherent-crease regimes).
  5. Exhaustive S_8 (40,320) lane-permutation automorphism check (|Aut| = 1)
     and 512-bit NUMS round-constant GF(2)-rank verification (16 / 16).

Usage:
    python3 analysis/run.py origami_reduced_round [--quick]
"""

import hashlib
import itertools
import math
import struct
import sys
import numpy as np

MASK64 = 0xFFFFFFFFFFFFFFFF
ROUNDS = 16
LANE_ROT = (0, 11, 23, 37, 7, 19, 31, 43)
ARX_ROT0 = (13, 29, 41, 53)
ARX_ROT1 = (17, 31, 47, 59)
ARX_ROT2 = (19, 37, 43, 61)

U64_ZERO = np.uint64(0)
U64_ONE = np.uint64(1)
U64_M55 = np.uint64(0x5555555555555555)
U64_M33 = np.uint64(0x3333333333333333)
U64_M0F = np.uint64(0x0F0F0F0F0F0F0F0F)
U64_M00FF = np.uint64(0x00FF00FF00FF00FF)
U64_MFFFF = np.uint64(0x0000FFFF0000FFFF)

POPCNT8 = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint32)


def _build_origami_constants():
    buf = hashlib.shake_256(b"OHQC-ORIGAMI-CONSTANTS-V1").digest((ROUNDS * 8 * 3 + ROUNDS) * 8)
    rc, tc, t1, tp = [], [], [], []
    off = 0
    for _ in range(ROUNDS * 8):
        rc.append(struct.unpack_from("<Q", buf, off)[0])
        tc.append(struct.unpack_from("<Q", buf, off + 8)[0] | 5)
        t1.append((struct.unpack_from("<Q", buf, off + 16)[0] & 0x3FFFFFFFFFFFFFFF) | 0x4000000000000000)
        off += 24
    for _ in range(ROUNDS):
        tp.append((struct.unpack_from("<Q", buf, off)[0] & 0x3FFFFFFFFFFFFFFF) | 0x4000000000000000)
        off += 8
    return rc, tc, t1, tp


ROUND_CONST, TSTEP_CONST, TAU_1D, TAU_PAIR = _build_origami_constants()
RC_U64 = [np.uint64(v) for v in ROUND_CONST]
TC_U64 = [np.uint64(v) for v in TSTEP_CONST]
T1_U64 = [np.uint64(v) for v in TAU_1D]
TP_U64 = [np.uint64(v) for v in TAU_PAIR]


def splitmix64_array(seed: int, count: int) -> np.ndarray:
    """Deterministic platform-independent SplitMix64 uint64 stream."""
    idx = np.arange(1, count + 1, dtype=np.uint64)
    z = np.uint64(seed & MASK64) + idx * np.uint64(0x9E3779B97F4A7C15)
    z = (z ^ (z >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
    z = (z ^ (z >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
    return z ^ (z >> np.uint64(31))


def splitmix64_states(seed: int, n_samples: int) -> np.ndarray:
    """Deterministic (8, n_samples) uint64 state batch."""
    return splitmix64_array(seed, 8 * n_samples).reshape(8, n_samples).copy()


def bitrev64_np(x: np.ndarray) -> np.ndarray:
    x = ((x & U64_M55) << U64_ONE) | ((x >> U64_ONE) & U64_M55)
    x = ((x & U64_M33) << np.uint64(2)) | ((x >> np.uint64(2)) & U64_M33)
    x = ((x & U64_M0F) << np.uint64(4)) | ((x >> np.uint64(4)) & U64_M0F)
    x = ((x & U64_M00FF) << np.uint64(8)) | ((x >> np.uint64(8)) & U64_M00FF)
    x = ((x & U64_MFFFF) << np.uint64(16)) | ((x >> np.uint64(16)) & U64_MFFFF)
    return (x << np.uint64(32)) | (x >> np.uint64(32))


def rotl64_np(x: np.ndarray, r: int) -> np.ndarray:
    r &= 63
    if r == 0:
        return x
    rs = np.uint64(r)
    ls = np.uint64(64 - r)
    return (x << rs) | (x >> ls)


def rotr64_np(x: np.ndarray, r: int) -> np.ndarray:
    r &= 63
    if r == 0:
        return x
    rs = np.uint64(r)
    ls = np.uint64(64 - r)
    return (x >> rs) | (x << ls)


def popcount64_np(x: np.ndarray) -> np.ndarray:
    b = x.view(np.uint8)
    return POPCNT8[b].reshape(*x.shape, 8).sum(axis=-1)


def state_bit_counts_512(diff_st: np.ndarray) -> np.ndarray:
    """Given diff_st of shape (8, N) uint64, return count of 1s per 512 bit position."""
    b = diff_st.astype("<u8", copy=False).view(np.uint8).reshape(8, diff_st.shape[1], 8)
    bits = np.unpackbits(b, axis=-1, bitorder="little")  # (8, N, 64)
    return bits.sum(axis=1, dtype=np.uint32).reshape(512)


def batch_bit_counts_512(diff_batch: np.ndarray) -> np.ndarray:
    """Given diff_batch of shape (8, K, N) uint64, return (K, 512) uint32 bit counts across N."""
    _, k_cnt, n_cnt = diff_batch.shape
    b = diff_batch.astype("<u8", copy=False).view(np.uint8).reshape(8, k_cnt, n_cnt, 8)
    bits = np.unpackbits(b, axis=-1, bitorder="little")  # (8, K, N, 64)
    return np.transpose(bits.sum(axis=2, dtype=np.uint32), (1, 0, 2)).reshape(k_cnt, 512)


def state_bits_matrix(diff_st: np.ndarray) -> np.ndarray:
    """Given diff_st of shape (8, N) uint64, return (N, 512) float32 bit matrix in {0.0, 1.0}."""
    n = diff_st.shape[1]
    b = diff_st.astype("<u8", copy=False).view(np.uint8).reshape(8, n, 8)
    bits = np.unpackbits(b, axis=-1, bitorder="little")  # (8, n, 64)
    return np.transpose(bits, (1, 0, 2)).reshape(n, 512).astype(np.float32)


def origami_np(st_in: np.ndarray, rounds: int, mode: str = "full", table_off: int = 0) -> np.ndarray:
    """Vectorized reduced-round Origami-512 over shape (8, N) uint64.

    mode:
      - 'full'      : Full Origami-512 (TStep64 + BitRev64 + laneRot + Fold1D + PairCrease + ARX)
      - 'no_crease' : Ablation A (TStep64 + laneRot + ARX; no BitRev64, Fold1D, or PairCrease)
      - 'pure_t'    : Ablation B (TStep64 + XOR butterfly; no BitRev64, folds, ADD64, or rotations)
      - 'pure_arx'  : Uncreased pure-ARX rotational-symmetry control (3-stage ARX butterfly only)
    """
    st = st_in.copy()
    with np.errstate(over="ignore"):
        for r in range(rounds):
            rr = (r + table_off) & 15
            base = rr * 8
            if mode == "full":
                for i in range(8):
                    x = st[i] ^ RC_U64[base + i]
                    x = x + ((x * x) | TC_U64[base + i])
                    x = rotl64_np(bitrev64_np(x), LANE_ROT[i])
                    tau = T1_U64[base + i]
                    st[i] = np.where(x < tau, tau - U64_ONE - x, x)
                tp = TP_U64[rr]
                for j in range(4):
                    a, b = st[2 * j].copy(), st[2 * j + 1].copy()
                    sw = (a + b) < tp
                    st[2 * j] = np.where(sw, b, a)
                    st[2 * j + 1] = np.where(sw, a, b)
            elif mode == "no_crease":
                for i in range(8):
                    x = st[i] ^ RC_U64[base + i]
                    x = x + ((x * x) | TC_U64[base + i])
                    st[i] = rotl64_np(x, LANE_ROT[i])
            elif mode == "pure_t":
                for i in range(8):
                    x = st[i] ^ RC_U64[base + i]
                    st[i] = x + ((x * x) | TC_U64[base + i])
                for j in range(4):
                    st[2 * j] ^= st[2 * j + 1]
                    st[2 * j + 1] ^= st[2 * j]
                for j in range(2):
                    st[4 * j] ^= st[4 * j + 2]
                    st[4 * j + 2] ^= st[4 * j]
                    st[4 * j + 1] ^= st[4 * j + 3]
                    st[4 * j + 3] ^= st[4 * j + 1]
                for j in range(4):
                    st[j] ^= st[j + 4]
                    st[j + 4] ^= st[j]
                continue
            elif mode == "pure_arx":
                pass
            else:
                raise ValueError(mode)

            for j in range(4):
                st[2 * j] = st[2 * j] + st[2 * j + 1]
                st[2 * j + 1] = rotl64_np(st[2 * j + 1], ARX_ROT0[j]) ^ st[2 * j]
            for j in range(2):
                st[4 * j] = st[4 * j] + st[4 * j + 2]
                st[4 * j + 2] = rotl64_np(st[4 * j + 2], ARX_ROT1[2 * j]) ^ st[4 * j]
                st[4 * j + 1] = st[4 * j + 1] + st[4 * j + 3]
                st[4 * j + 3] = rotl64_np(st[4 * j + 3], ARX_ROT1[2 * j + 1]) ^ st[4 * j + 1]
            for j in range(4):
                st[j] = st[j] + st[j + 4]
                st[j + 4] = rotl64_np(st[j + 4], ARX_ROT2[j]) ^ st[j]
    return st


def origami_inv_np(st_in: np.ndarray, rounds: int, table_off: int = 0) -> np.ndarray:
    """Vectorized inverse reduced-round Origami-512 over shape (8, N) uint64."""
    st = st_in.copy()
    with np.errstate(over="ignore"):
        for r_rev in range(rounds):
            r = (rounds - 1) - r_rev
            rr = (r + table_off) & 15
            base = rr * 8

            for j in range(4):
                st[j + 4] = rotr64_np(st[j + 4] ^ st[j], ARX_ROT2[j])
                st[j] = st[j] - st[j + 4]
            for j in range(2):
                st[4 * j + 3] = rotr64_np(st[4 * j + 3] ^ st[4 * j + 1], ARX_ROT1[2 * j + 1])
                st[4 * j + 1] = st[4 * j + 1] - st[4 * j + 3]
                st[4 * j + 2] = rotr64_np(st[4 * j + 2] ^ st[4 * j + 0], ARX_ROT1[2 * j])
                st[4 * j + 0] = st[4 * j + 0] - st[4 * j + 2]
            for j in range(4):
                st[2 * j + 1] = rotr64_np(st[2 * j + 1] ^ st[2 * j], ARX_ROT0[j])
                st[2 * j] = st[2 * j] - st[2 * j + 1]

            tp = TP_U64[rr]
            for j in range(4):
                a, b = st[2 * j].copy(), st[2 * j + 1].copy()
                sw = (a + b) < tp
                st[2 * j] = np.where(sw, b, a)
                st[2 * j + 1] = np.where(sw, a, b)

            for i in range(8):
                tau = T1_U64[base + i]
                x = np.where(st[i] < tau, tau - U64_ONE - st[i], st[i])
                y = bitrev64_np(rotr64_np(x, LANE_ROT[i]))
                tc = TC_U64[base + i]
                u = np.zeros_like(y)
                for _ in range(64):
                    u = y - ((u * u) | tc)
                st[i] = u ^ RC_U64[base + i]
    return st


def invert_lane0_pre_fold(target_u: np.ndarray) -> np.ndarray:
    """Inverts round-0 lane-0 map prior to Fold1D so rotl(bitrev(tstep(x ^ rc0)), rot0) == target_u."""
    with np.errstate(over="ignore"):
        y = bitrev64_np(rotr64_np(target_u, LANE_ROT[0]))
        tc = TC_U64[0]
        u = np.zeros_like(y)
        for _ in range(64):
            u = y - ((u * u) | tc)
        return u ^ RC_U64[0]


def check_reduced_round_sac(quick: bool) -> None:
    n_sac = 64 if quick else 1024
    print(f"=== 1. Reduced-Round 512x512 SAC & Ablations Across R = 1..6 (N = {n_sac} / bit) ===")
    print("Round | Full Origami-512 (meanHW / max|p-0.5| / active%) | No-BitRev/Folds (meanHW / max|p-0.5|) | Pure-TFunc+XOR (MSB meanHW)")
    print("------+--------------------------------------------------+---------------------------------------+----------------------------")

    chunk_bits = 32
    for r_lim in range(1, 7):
        base = splitmix64_states(0x51A00000 + r_lim, n_sac)
        out_full_0 = origami_np(base, r_lim, "full")
        assert np.array_equal(origami_inv_np(out_full_0, r_lim), base)
        out_nocr_0 = origami_np(base, r_lim, "no_crease")
        out_pure_0 = origami_np(base, r_lim, "pure_t")

        sum_p_full = 0.0
        max_bias_full = 0.0
        active_full = 0
        sum_p_nocr = 0.0
        max_bias_nocr = 0.0
        msb_pure_hw = 0.0

        for b_start in range(0, 512, chunk_bits):
            # Tile base across chunk_bits perturbations -> shape (8, chunk_bits, n_sac)
            pert = np.broadcast_to(base[:, None, :], (8, chunk_bits, n_sac)).copy()
            for k in range(chunk_bits):
                ib = b_start + k
                pert[ib >> 6, k, :] ^= np.uint64(1 << (ib & 63))
            pert_flat = pert.reshape(8, chunk_bits * n_sac)

            df_all = (
                origami_np(pert_flat, r_lim, "full").reshape(8, chunk_bits, n_sac)
                ^ out_full_0[:, None, :]
            )
            dn_all = (
                origami_np(pert_flat, r_lim, "no_crease").reshape(8, chunk_bits, n_sac)
                ^ out_nocr_0[:, None, :]
            )

            cnt_full_mat = batch_bit_counts_512(df_all).astype(np.float64) / n_sac
            sum_p_full += float(cnt_full_mat.sum())
            mb_f = float(np.abs(cnt_full_mat - 0.5).max())
            if mb_f > max_bias_full:
                max_bias_full = mb_f
            active_full += int(np.count_nonzero((cnt_full_mat > 0.0) & (cnt_full_mat < 1.0)))

            cnt_nocr_mat = batch_bit_counts_512(dn_all).astype(np.float64) / n_sac
            sum_p_nocr += float(cnt_nocr_mat.sum())
            mb_n = float(np.abs(cnt_nocr_mat - 0.5).max())
            if mb_n > max_bias_nocr:
                max_bias_nocr = mb_n

        # Pure-TFunc+XOR on all 8 MSB positions (bits 63, 127, ..., 511) in one batch
        pert_msb = np.broadcast_to(base[:, None, :], (8, 8, n_sac)).copy()
        for lw in range(8):
            pert_msb[lw, lw, :] ^= np.uint64(1 << 63)
        dp_msb = (
            origami_np(pert_msb.reshape(8, 8 * n_sac), r_lim, "pure_t").reshape(8, 8, n_sac)
            ^ out_pure_0[:, None, :]
        )
        msb_pure_hw = float(popcount64_np(dp_msb).sum()) / (8.0 * n_sac * 512.0)

        mean_full = sum_p_full / (512.0 * 512.0)
        act_pct = 100.0 * active_full / (512.0 * 512.0)
        mean_nocr = sum_p_nocr / (512.0 * 512.0)
        mean_pure_msb = msb_pure_hw

        print(
            f"  R={r_lim} |   {mean_full:.5f}   /   {max_bias_full:.5f}   /  {act_pct:6.2f}%           "
            f"|   {mean_nocr:.5f}   /   {max_bias_nocr:.5f}             "
            f"|   {mean_pure_msb:.5f} ({512.0 * mean_pure_msb:4.1f} / 512 bits)"
        )

        assert mean_pure_msb < 0.02
        if r_lim == 2:
            assert max_bias_nocr == 0.5
        if r_lim >= 2:
            assert active_full == 512 * 512
            assert 0.495 <= mean_full <= 0.505
            assert max_bias_full < (0.39 if quick else 0.11)


def check_crease_differentials_and_bic(quick: bool) -> None:
    n_tgt = 1024 if quick else 16384
    print(f"\n=== 2. Crease-Threshold Differentials & 130,816-Pair BIC Across R = 1..5 (N = {n_tgt}) ===")
    print("Round | LSB-0 (meanHW / maxBias) | MSB-63 (meanHW / maxBias) | Fold1D tau-1..tau (meanHW / maxBias) | PairCrease tau-1..tau (meanHW / maxBias)")
    print("------+--------------------------+---------------------------+--------------------------------------+-----------------------------------------")

    x_fold_lo = invert_lane0_pre_fold(np.array([TAU_1D[0] - 1], dtype=np.uint64))[0]
    x_fold_hi = invert_lane0_pre_fold(np.array([TAU_1D[0]], dtype=np.uint64))[0]

    bic_lines = []
    tri_r, tri_c = np.triu_indices(512, k=1)

    for r_lim in range(1, 6):
        cells = []
        for kind in range(4):
            a = splitmix64_states(0x52B00000 + (r_lim << 8) + kind, n_tgt)
            b = a.copy()
            if kind == 0:
                b[0] ^= U64_ONE
            elif kind == 1:
                b[0] ^= np.uint64(1 << 63)
            elif kind == 2:
                a[0] = x_fold_lo
                b[0] = x_fold_hi
            else:
                with np.errstate(over="ignore"):
                    x1 = a[1] ^ RC_U64[1]
                    x1 = x1 + ((x1 * x1) | TC_U64[1])
                    x1 = rotl64_np(bitrev64_np(x1), LANE_ROT[1])
                    t1 = T1_U64[1]
                    y1 = np.where(x1 < t1, t1 - U64_ONE - x1, x1)
                    y0_lo = TP_U64[0] - U64_ONE - y1
                    y0_hi = TP_U64[0] - y1
                    t0 = T1_U64[0]
                    u0_lo = np.where(y0_lo < t0, t0 - U64_ONE - y0_lo, y0_lo)
                    u0_hi = np.where(y0_hi < t0, t0 - U64_ONE - y0_hi, y0_hi)
                a[0] = invert_lane0_pre_fold(u0_lo)
                b[0] = invert_lane0_pre_fold(u0_hi)

            diff = origami_np(a, r_lim, "full") ^ origami_np(b, r_lim, "full")
            cnt = state_bit_counts_512(diff).astype(np.float64) / n_tgt
            mean_hw = float(cnt.mean())
            max_b = float(np.abs(cnt - 0.5).max())
            cells.append((mean_hw, max_b))

            if kind in (0, 1):
                # Exact 130,816-pair Pr[dy_j ^ dy_k = 1] via Pr[1,0] + Pr[0,1] = p_j + p_k - 2 * Pr[1,1]
                mat = state_bits_matrix(diff)
                p1 = mat.mean(axis=0)
                p11 = (mat.T @ mat) / float(n_tgt)
                pxor = p1[:, None] + p1[None, :] - 2.0 * p11
                pair_bias = np.abs(pxor[tri_r, tri_c] - 0.5)
                lbl = "LSB-0 " if kind == 0 else "MSB-63"
                mean_bic = float(pair_bias.mean())
                max_bic = float(pair_bias.max())
                bic_lines.append((r_lim, lbl, mean_bic, max_bic))
                if r_lim >= 2:
                    assert max_bic < (0.16 if quick else 0.04)

        if r_lim >= 2:
            for mhw, mb in cells:
                assert 0.49 <= mhw <= 0.51
                assert mb < (0.14 if quick else 0.03)

        print(
            f"  R={r_lim} |   {cells[0][0]:.5f} / {cells[0][1]:.5f}      "
            f"|   {cells[1][0]:.5f} / {cells[1][1]:.5f}       "
            f"|       {cells[2][0]:.5f} / {cells[2][1]:.5f}              "
            f"|        {cells[3][0]:.5f} / {cells[3][1]:.5f}"
        )

    print("  Pairwise BIC across all 130,816 output bit pairs:")
    for r_lim, lbl, mean_bic, max_bic in bic_lines:
        print(f"    R={r_lim} ({lbl} flip): mean|Pr[dy_j ^ dy_k = 1] - 0.5| = {mean_bic:.5f}, max = {max_bic:.5f}")


def check_rx_boomerang_cross_and_integrals(quick: bool) -> None:
    n_rx = 1024 if quick else 16384
    print(f"\n=== 3. Rotational-XOR, Boomerang Quartet, Cross-Constant C_R, & Lambda-Set Integrals (N = {n_rx}) ===")
    print("Round | Shift | Origami-512 RX (meanHW / maxBias) | Uncreased Pure-ARX Control RX (meanHW / maxBias)")
    print("------+-------+-----------------------------------+-------------------------------------------------")

    for r_lim in range(1, 4):
        for gamma in (1, 8, 16, 32):
            a = splitmix64_states(0x53C00000 + (r_lim << 8) + gamma, n_rx)
            b = rotl64_np(a, gamma)

            ya = origami_np(a, r_lim, "full")
            yb = origami_np(b, r_lim, "full")
            rx_orig = rotl64_np(ya, gamma) ^ yb
            c_orig = state_bit_counts_512(rx_orig).astype(np.float64) / n_rx
            m_orig, mb_orig = float(c_orig.mean()), float(np.abs(c_orig - 0.5).max())

            ca = origami_np(a, r_lim, "pure_arx")
            cb = origami_np(b, r_lim, "pure_arx")
            rx_ctrl = rotl64_np(ca, gamma) ^ cb
            c_ctrl = state_bit_counts_512(rx_ctrl).astype(np.float64) / n_rx
            m_ctrl, mb_ctrl = float(c_ctrl.mean()), float(np.abs(c_ctrl - 0.5).max())

            print(
                f"  R={r_lim} | g={gamma:2d}  |       {m_orig:.5f} / {mb_orig:.5f}           "
                f"|            {m_ctrl:.5f} / {mb_ctrl:.5f}"
            )
            assert 0.49 <= m_orig <= 0.51
            assert mb_orig < (0.14 if quick else 0.03)
            if r_lim == 1:
                assert mb_ctrl == 0.5

    print("\n  Boomerang quartet return & cross-constant turnaround C_R(x) = P2_R^-1(P1_R(x)):")
    for r_lim in range(1, 6):
        p1 = splitmix64_states(0x54D00000 + r_lim, n_rx)
        p2 = p1.copy()
        p2[0] ^= U64_ONE
        c1 = origami_np(p1, r_lim, "full", table_off=0)
        c2 = origami_np(p2, r_lim, "full", table_off=0)
        d1 = c1.copy()
        d2 = c2.copy()
        d1[4] ^= np.uint64(1 << 63)
        d2[4] ^= np.uint64(1 << 63)
        p3 = origami_inv_np(d1, r_lim, table_off=0)
        p4 = origami_inv_np(d2, r_lim, table_off=0)
        q_diff = p3 ^ p4
        q_diff[0] ^= U64_ONE
        hws = popcount64_np(q_diff).sum(axis=0)
        exact_ret = int(np.count_nonzero(hws == 0))
        mean_hd = float(hws.mean()) / 512.0
        min_hd = int(hws.min())

        # Cross-constant C_R = P2_R^-1(P1_R(x)) with 1-bit flip on lane 0 bit 0
        x0 = p1
        x1 = p2
        cx0 = origami_inv_np(origami_np(x0, r_lim, "full", table_off=0), r_lim, table_off=8)
        cx1 = origami_inv_np(origami_np(x1, r_lim, "full", table_off=0), r_lim, table_off=8)
        cc = state_bit_counts_512(cx0 ^ cx1).astype(np.float64) / n_rx
        c_sac, c_mb = float(cc.mean()), float(np.abs(cc - 0.5).max())

        print(
            f"    R={r_lim} | Boomerang exact={exact_ret:5d}/{n_rx}, meanHD={mean_hd:.5f} (minHD={min_hd:3d}/512) "
            f"| Cross C_R SAC={c_sac:.5f} (maxBias={c_mb:.5f})"
        )
        if r_lim >= 2:
            assert exact_ret == 0
            assert 0.49 <= mean_hd <= 0.51
            assert 0.49 <= c_sac <= 0.51

    n_cosets = 16 if quick else 32
    dims = (4, 8) if quick else (4, 8, 12)
    print(f"\n  Higher-order Lambda-set integral zero-sum audit ({n_cosets} random cosets):")
    for d in dims:
        n_pts = 1 << d
        idx = np.arange(n_pts, dtype=np.uint64)
        for r_lim in range(1, 5):
            lsb_zero_mask = np.full(8, np.uint64(MASK64), dtype=np.uint64)
            msb_zero_mask = np.full(8, np.uint64(MASK64), dtype=np.uint64)
            pure_zero_mask = np.full(8, np.uint64(MASK64), dtype=np.uint64)

            for c_idx in range(n_cosets):
                coset = splitmix64_array(0x55E00000 + (d << 16) + (r_lim << 8) + c_idx, 8)
                st_lsb = np.broadcast_to(coset[:, None], (8, n_pts)).copy()
                st_msb = st_lsb.copy()
                # Distribute d active bits across low bits vs high bits of lanes 0..min(7, d-1)
                for b_i in range(d):
                    lane = b_i & 7
                    bit_on = ((idx >> np.uint64(b_i)) & U64_ONE)
                    st_lsb[lane] ^= bit_on << np.uint64(b_i >> 3)
                    st_msb[lane] ^= bit_on << np.uint64(63 - (b_i >> 3))

                y_lsb = origami_np(st_lsb, r_lim, "full")
                y_msb = origami_np(st_msb, r_lim, "full")
                y_pure = origami_np(st_msb, r_lim, "pure_t")

                xor_lsb = np.bitwise_xor.reduce(y_lsb, axis=1)
                xor_msb = np.bitwise_xor.reduce(y_msb, axis=1)
                xor_pure = np.bitwise_xor.reduce(y_pure, axis=1)

                lsb_zero_mask &= ~xor_lsb
                msb_zero_mask &= ~xor_msb
                pure_zero_mask &= ~xor_pure

            bal_lsb = int(popcount64_np(lsb_zero_mask).sum())
            bal_msb = int(popcount64_np(msb_zero_mask).sum())
            bal_pure = int(popcount64_np(pure_zero_mask).sum())
            print(
                f"    dim d={d:2d} (2^{d:<2d}={n_pts:4d} texts x {n_cosets:2d} cosets), R={r_lim} "
                f"| Balanced bits: Origami-LSB={bal_lsb:3d}/512, Origami-MSB={bal_msb:3d}/512 | Pure-TFunc-MSB={bal_pure:3d}/512"
            )
            assert bal_pure == 512
            if r_lim >= 2:
                assert bal_lsb == 0 and bal_msb == 0


def check_exact_word_activity_and_sunit_spectrum() -> None:
    print("\n=== 4. ARX Hull Oracle, Scaled w=8 S-Unit Spectrum, & Exact R=1..16 Tropical DP Bounds ===")

    # 4a. Exhaustive 8-bit ARX butterfly word-activity hull oracle check (all 65,536 (u,v) for representative diffs)
    observed = set()
    rho = 3
    u_grid = np.arange(256, dtype=np.uint16)[:, None]
    v_grid = np.arange(256, dtype=np.uint16)[None, :]
    up1 = (u_grid + v_grid) & 0xFF
    vp1 = (((v_grid << rho) | (v_grid >> (8 - rho))) & 0xFF) ^ up1
    for du in (0, 1, 2, 0x15, 0x80, 0xFF):
        for dv in (0, 1, 2, 0x15, 0x80, 0xFF):
            u2 = u_grid ^ du
            v2 = v_grid ^ dv
            up2 = (u2 + v2) & 0xFF
            vp2 = (((v2 << rho) | (v2 >> (8 - rho))) & 0xFF) ^ up2
            dup = (up1 ^ up2) != 0
            dvp = (vp1 ^ vp2) != 0
            ua, va = int(du != 0), int(dv != 0)
            for upa in (0, 1):
                for vpa in (0, 1):
                    if np.any((dup == bool(upa)) & (dvp == bool(vpa))):
                        observed.add((ua, va, upa, vpa))

    polytope = set()
    for ua, va, upa, vpa in itertools.product((0, 1), repeat=4):
        if (
            upa <= ua + va
            and vpa <= ua + va
            and upa + vpa >= ua
            and upa + vpa >= va
            and upa >= ua - va
            and vpa >= ua - va
            and upa >= va - ua
        ):
            polytope.add((ua, va, upa, vpa))
    assert observed == polytope and len(polytope) == 7
    print(f"  1-step ARX butterfly word-activity hull oracle : PASS ({len(polytope)} / 16 realizable tuples, 0 hull gap)")

    # 4b. Scaled w = 8 single-lane S-unit DDT/LAT spectrum across rotations rot = 0..7
    def bitrev8(val: int) -> int:
        res = 0
        for b_idx in range(8):
            if (val >> b_idx) & 1:
                res |= 1 << (7 - b_idx)
        return res

    rc8 = ROUND_CONST[0] & 0xFF
    tc8 = (TSTEP_CONST[0] & 0xFF) | 5
    tau8 = 0x40 + (TAU_1D[0] & 0x3F)
    lat_max_by_rot = []
    ddt_max_by_rot = []
    for rot in range(8):
        sbox = np.zeros(256, dtype=np.int32)
        for x in range(256):
            u = x ^ rc8
            u = (u + ((u * u) | tc8)) & 0xFF
            u = bitrev8(u)
            u = ((u << rot) | (u >> (8 - rot))) & 0xFF
            if u < tau8:
                u = (tau8 - 1 - u) & 0xFF
            sbox[x] = u
        assert len(set(sbox.tolist())) == 256
        max_ddt = 0
        for dx in range(1, 256):
            m = int(np.bincount(sbox ^ sbox[np.arange(256) ^ dx], minlength=256).max())
            if m > max_ddt:
                max_ddt = m
        ddt_max_by_rot.append(max_ddt)
        max_lat = 0
        for beta in range(1, 256):
            par = POPCNT8[sbox & beta] & 1
            vec = 1 - 2 * par.astype(np.int32)
            h = 1
            while h < 256:
                vec = vec.reshape(-1, 2, h)
                vec = np.concatenate([vec[:, 0, :] + vec[:, 1, :], vec[:, 0, :] - vec[:, 1, :]], axis=1).reshape(256)
                h <<= 1
            m = int(np.abs(vec[1:]).max())
            if m > max_lat:
                max_lat = m
        lat_max_by_rot.append(max_lat)

    ddt_summary = ", ".join(f"rot{r}:{m}/256" for r, m in enumerate(ddt_max_by_rot))
    lat_summary = ", ".join(f"rot{r}:{m}/256" for r, m in enumerate(lat_max_by_rot))
    print(f"  Scaled w=8 isolated S-unit max DDT by rot      : {ddt_summary}")
    print(f"  Scaled w=8 isolated S-unit max |LAT| by rot    : {lat_summary}")
    print("    [Note: isolated lanes with rot placing TStep's 2 GF(2)-affine LSBs outside Fold1D borrow bits")
    print("     reach DDT/|LAT|=256/256; word-activity counts below are structural lower bounds, not AES-like S-box exponents.]")
    assert ddt_max_by_rot[0] == 256 and max(ddt_max_by_rot[2:]) < 256
    assert lat_max_by_rot[0] == 256 and max(lat_max_by_rot[4:]) < 256

    # 4c. Exact 255-state Tropical dynamic programming over 8-lane word-activity transitions (R = 1..16)
    arx_tuples = sorted(polytope)

    def build_transitions(free_crease: bool, lin_dual: bool) -> dict[int, dict[int, int]]:
        arx_map: dict[tuple[int, int], list[tuple[int, int, int]]] = {(0, 0): [], (0, 1): [], (1, 0): [], (1, 1): []}
        for ua, va, upa, vpa in arx_tuples:
            add_c = (1 if upa else 0) if lin_dual else (1 if (ua or va) else 0)
            arx_map[(ua, va)].append((upa, vpa, add_c))

        crease_map: dict[tuple[int, int], list[tuple[int, int]]] = {(0, 0): [(0, 0)], (0, 1): [], (1, 0): [], (1, 1): []}
        for a, b in ((0, 1), (1, 0), (1, 1)):
            crease_map[(a, b)] = [(0, 1), (1, 0), (1, 1)] if free_crease else sorted({(a, b), (b, a)})

        def step_layer(states: dict[int, int], pairs: list[tuple[int, int]], gmap: dict) -> dict[int, int]:
            nxt: dict[int, int] = {}
            for st, cost in states.items():
                bits = [(st >> i) & 1 for i in range(8)]
                opts = [gmap[(bits[i], bits[j])] for (i, j) in pairs]
                for c0, c1, c2, c3 in itertools.product(opts[0], opts[1], opts[2], opts[3]):
                    nb = list(bits)
                    ac = cost
                    for (i, j), val in zip(pairs, (c0, c1, c2, c3)):
                        nb[i], nb[j] = val[0], val[1]
                        if len(val) == 3:
                            ac += val[2]
                    nm = sum(nb[k] << k for k in range(8))
                    if nm not in nxt or ac < nxt[nm]:
                        nxt[nm] = ac
            return nxt

        p_cr = [(0, 1), (2, 3), (4, 5), (6, 7)]
        p_s0 = [(0, 1), (2, 3), (4, 5), (6, 7)]
        p_s1 = [(0, 2), (1, 3), (4, 6), (5, 7)]
        p_s2 = [(0, 4), (1, 5), (2, 6), (3, 7)]

        trans: dict[int, dict[int, int]] = {}
        for m in range(1, 256):
            st = {m: 0}
            if not lin_dual:
                st = step_layer(st, p_cr, crease_map)
                st = step_layer(st, p_s0, arx_map)
                st = step_layer(st, p_s1, arx_map)
                st = step_layer(st, p_s2, arx_map)
            else:
                st = step_layer(st, p_s2, arx_map)
                st = step_layer(st, p_s1, arx_map)
                st = step_layer(st, p_s0, arx_map)
                st = step_layer(st, p_cr, crease_map)
            trans[m] = st
        return trans

    tr_diff_free = build_transitions(True, False)
    tr_diff_coh = build_transitions(False, False)
    tr_lin_free = build_transitions(True, True)
    tr_lin_coh = build_transitions(False, True)

    def solve_dp(trans: dict[int, dict[int, int]], lin_dual: bool, count_adds: bool) -> list[int]:
        cur = {m: 0 for m in range(1, 256)}
        bounds = []
        for _ in range(ROUNDS):
            nxt: dict[int, int] = {}
            for m, c_prev in cur.items():
                for nm, add_c in trans[m].items():
                    s_mask = nm if lin_dual else m
                    step_c = add_c if count_adds else s_mask.bit_count()
                    tot = c_prev + step_c
                    if nm not in nxt or tot < nxt[nm]:
                        nxt[nm] = tot
            cur = nxt
            bounds.append(min(cur.values()))
        return bounds

    b_df = solve_dp(tr_diff_free, False, False)
    b_dc = solve_dp(tr_diff_coh, False, False)
    b_da = solve_dp(tr_diff_free, False, True)
    b_lf = solve_dp(tr_lin_free, True, False)
    b_lc = solve_dp(tr_lin_coh, True, False)
    b_la_f = solve_dp(tr_lin_free, True, True)
    b_la_c = solve_dp(tr_lin_coh, True, True)

    assert b_df == [1, 2, 5, 6, 8, 10, 11, 13, 15, 16, 18, 20, 21, 23, 25, 26]
    assert b_dc == b_df and b_lf == b_df and b_lc == b_df
    assert b_da == [3, 7, 13, 16, 20, 26, 29, 33, 39, 42, 46, 52, 55, 59, 65, 68]
    assert b_la_f == [0, 3, 6, 9, 12, 15, 18, 21, 24, 27, 30, 33, 36, 39, 42, 45]
    assert b_la_c == [0, 3, 7, 10, 13, 16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46]

    print("\n  Exact 16-round active 64-bit S-unit & ADD64 lower bounds (255-state Tropical DP, 0 heuristic gap):")
    print("  Round | Diff S-Units (Free / Coh) | Diff ADD64 | Lin Dual S-Units (Free / Coh) | Lin ADD64 (Free / Coh)")
    print("  ------+---------------------------+------------+-------------------------------+-----------------------")
    for idx in range(ROUNDS):
        print(
            f"   R={idx + 1:2d} |         {b_df[idx]:2d}   /   {b_dc[idx]:2d}       "
            f"|     {b_da[idx]:2d}     "
            f"|           {b_lf[idx]:2d}   /   {b_lc[idx]:2d}         "
            f"|       {b_la_f[idx]:2d}   /   {b_la_c[idx]:2d}"
        )

    print("\n  Quartet boomerang active 64-bit S-unit lower bounds (Free-Crease worst case):")
    for r_tot in (4, 6, 8, 12, 16):
        def min_quartet(eff_r: int) -> int:
            best = 10**9
            for r1 in range(eff_r + 1):
                r2 = eff_r - r1
                c1 = 0 if r1 == 0 else b_df[r1 - 1]
                c2 = 0 if r2 == 0 else b_df[r2 - 1]
                best = min(best, 2 * (c1 + c2))
            return best

        qs, q1, q2 = min_quartet(r_tot), min_quartet(r_tot - 1), min_quartet(r_tot - 2)
        print(f"    R={r_tot:2d} rounds | Strict (r1+r2=R): {qs:2d}, 1-Free-Middle (R-1): {q1:2d}, 2-Free-Middle (R-2): {q2:2d}")
        if r_tot == 16:
            assert (qs, q1, q2) == (50, 46, 44)


def check_automorphism_and_constant_rank() -> None:
    print("\n=== 5. Constant-Free Round S_8 Automorphism Group & NUMS Constant GF(2)-Rank ===")

    def const_free_round_np(st_in: np.ndarray) -> np.ndarray:
        st = st_in.copy()
        tau = np.uint64(1 << 62)
        tc5 = np.uint64(5)
        with np.errstate(over="ignore"):
            for i in range(8):
                x = st[i] + ((st[i] * st[i]) | tc5)
                x = rotl64_np(bitrev64_np(x), LANE_ROT[i])
                st[i] = np.where(x < tau, tau - U64_ONE - x, x)
            for j in range(4):
                a, b = st[2 * j].copy(), st[2 * j + 1].copy()
                sw = (a + b) < tau
                st[2 * j] = np.where(sw, b, a)
                st[2 * j + 1] = np.where(sw, a, b)
            for j in range(4):
                st[2 * j] = st[2 * j] + st[2 * j + 1]
                st[2 * j + 1] = rotl64_np(st[2 * j + 1], ARX_ROT0[j]) ^ st[2 * j]
            for j in range(2):
                st[4 * j + 0] = st[4 * j + 0] + st[4 * j + 2]
                st[4 * j + 2] = rotl64_np(st[4 * j + 2], ARX_ROT1[2 * j]) ^ st[4 * j + 0]
                st[4 * j + 1] = st[4 * j + 1] + st[4 * j + 3]
                st[4 * j + 3] = rotl64_np(st[4 * j + 3], ARX_ROT1[2 * j + 1]) ^ st[4 * j + 1]
            for j in range(4):
                st[j] = st[j] + st[j + 4]
                st[j + 4] = rotl64_np(st[j + 4], ARX_ROT2[j]) ^ st[j]
        return st

    probe_in = np.array(
        [((0x1122334455667788 * (i + 3)) + 0x99AABBCCDDEEFF01) & MASK64 for i in range(8)],
        dtype=np.uint64,
    )
    fx = const_free_round_np(probe_in[:, None])[:, 0]
    perms = np.array(list(itertools.permutations(range(8))), dtype=np.intp)  # (40320, 8)
    fpx = const_free_round_np(probe_in[perms].T)  # (8, 40320)
    pfx = fx[perms].T  # (8, 40320)
    match_idx = np.flatnonzero(np.all(fpx == pfx, axis=0))
    assert len(match_idx) == 1 and tuple(perms[match_idx[0]].tolist()) == tuple(range(8))
    n_commuting = int(len(match_idx))

    def gf2_rank(int_vecs: list[int]) -> int:
        basis: list[int] = []
        for v in int_vecs:
            x = v
            for b in basis:
                msb = b.bit_length() - 1
                if (x >> msb) & 1:
                    x ^= b
            if x != 0:
                basis.append(x)
                basis.sort(reverse=True)
        return len(basis)

    rc_vecs = [sum((ROUND_CONST[8 * r + i] & MASK64) << (64 * i) for i in range(8)) for r in range(ROUNDS)]
    tc_vecs = [sum((TSTEP_CONST[8 * r + i] & MASK64) << (64 * i) for i in range(8)) for r in range(ROUNDS)]
    rank_rc = gf2_rank(rc_vecs)
    rank_tc = gf2_rank(tc_vecs)
    hds = [(rc_vecs[a] ^ rc_vecs[b]).bit_count() for a in range(ROUNDS) for b in range(a + 1, ROUNDS)]
    assert rank_rc == ROUNDS and rank_tc == ROUNDS and min(hds) > 200

    print(f"  Constant-free round S_8 automorphism group size : {n_commuting} / 40320 (identity only: True)")
    print(f"  16 x 512-bit ROUND_CONST / TSTEP_CONST GF(2) rank : {rank_rc} / 16 and {rank_tc} / 16")
    print(f"  Pairwise ROUND_CONST Hamming distance (120 pairs) : min = {min(hds)}, mean = {sum(hds) / len(hds):.2f} / 512, max = {max(hds)}")


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]
    check_reduced_round_sac(quick)
    check_crease_differentials_and_bic(quick)
    check_rx_boomerang_cross_and_integrals(quick)
    check_exact_word_activity_and_sunit_spectrum()
    check_automorphism_and_constant_rank()
    print("\nALL ORIGAMI-512 REDUCED-ROUND, TROPICAL DP, AND STRUCTURAL CHECKS PASSED.")


if __name__ == "__main__":
    main()
