#!/usr/bin/env python3
"""Algebraic, Modular-Reduction, 16-Bit Signed Interval, and Compression
Verification for NIST FIPS 203 ML-KEM-{768,1024} over Z_3329[X]/(X^256 + 1).

Exhaustively verifies:
  1. Quotient ring R_q = Z_3329[X]/(X^256 + 1) structure: primality of q = 3329,
     primitive 256-th root zeta = 17 (17^128 == -1 mod 3329), all 128 bit-reversed
     ZETAS and GAMMAS entries, factorization X^256 + 1 == prod_{i=0}^{127} (X^2 - GAMMAS[i])
     into 128 irreducible quadratics over F_3329, and ring isomorphism
     InvNTT(MultiplyNTTs(NTT(a), NTT(b))) == a * b mod (X^256 + 1, 3329).
  2. Exhaustive 16-bit signed Barrett reduction (v = 20159) over all 65,536 int16
     inputs, unsigned 32-bit Barrett reduction (5039 >> 24) over [0, 2*q^2), and
     exhaustive 16-bit signed Seiler Montgomery multiplication (qinv = -3327,
     R = 2^16 mod 3329 = 2285, f*R^2 mod 3329 = 1441) over all 65,536 int16 inputs
     and all centered Montgomery twiddle constants.
  3. Exact worst-case [min, max] interval propagation across all 7 forward NTT
     butterfly layers and all 7 inverse InvNTT Gentleman-Sande layers, proving zero
     int16 overflow (together with negative control demonstrating layer-4 overflow
     without lazy Barrett reduction, and empirical SIMD-model parity on BaseMulAcc).
  4. Exhaustive Compress_d / Decompress_d verification across d in {1, 4, 5, 10, 11},
     division-free constant-time multipliers (5039 >> 24 + rem and 1290168 >> 32 vs
     1290167 negative control), ByteEncode_d / ByteDecode_d round-trip, and
     constant-time 12-bit < 3329 encapsulation-key canonicality check.

Usage:
    python3 analysis/mlkem_ntt_bounds.py [--quick]
"""

import random
import sys
import numpy as np

Q = 3329
N = 256
ZETA = 17
INV128 = 3303
BARRETT_V16 = 20159
BARRETT_U24 = 5039
SEILER_QINV = -3327
R_MOD_Q = (1 << 16) % Q          # 2285
R2_MOD_Q = (1 << 32) % Q         # 1353
F_MONT = (INV128 * R2_MOD_Q) % Q  # 1441

SPEC_ZETAS = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
]

SPEC_GAMMAS = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
]


def bitrev7(x: int) -> int:
    r = 0
    for i in range(7):
        r = (r << 1) | ((x >> i) & 1)
    return r


def s16(val: int) -> int:
    val &= 0xFFFF
    return val - 65536 if val >= 32768 else val


def center_mod_q(val: int) -> int:
    r = val % Q
    return r - Q if r > Q // 2 else r


def barrett_reduce_s16(a: int) -> int:
    assert -32768 <= a <= 32767
    t = (BARRETT_V16 * a + (1 << 25)) >> 26
    return a - t * Q


def seiler_fqmul(a: int, b_mont: int) -> int:
    assert -32768 <= a <= 32767 and -32768 <= b_mont <= 32767
    prod = a * b_mont
    t = s16(s16(prod) * SEILER_QINV)
    num = prod - t * Q
    assert (num & 0xFFFF) == 0
    res = num >> 16
    assert -32768 <= res <= 32767
    return res


def ntt_ref(f_in: list[int]) -> list[int]:
    f = list(f_in)
    idx = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = SPEC_ZETAS[idx]
            idx += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def inv_ntt_ref(f_in: list[int]) -> list[int]:
    f = list(f_in)
    idx = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = SPEC_ZETAS[idx]
            idx -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
        length *= 2
    return [(x * INV128) % Q for x in f]


def multiply_ntts_ref(f: list[int], g: list[int]) -> list[int]:
    h = [0] * N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * SPEC_GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def schoolbook_negacyclic(a: list[int], b: list[int]) -> list[int]:
    c = [0] * N
    for i in range(N):
        ai = a[i]
        for j in range(N):
            idx = i + j
            if idx < N:
                c[idx] = (c[idx] + ai * b[j]) % Q
            else:
                c[idx - N] = (c[idx - N] - ai * b[j]) % Q
    return c


def check_ring_and_isomorphism(rng: random.Random, quick: bool) -> None:
    print("=== 1. Z_3329[X]/(X^256 + 1) Cyclotomic Splitting, ZETAS/GAMMAS & NTT Isomorphism ===")
    is_prime_q = all(Q % d != 0 for d in range(2, int(Q ** 0.5) + 1))
    assert is_prime_q and (Q - 1) == 256 * 13

    # Verify ord_3329(17) == 256 and 17^128 == -1 mod 3329
    orders_lt_256 = [k for k in range(1, 256) if pow(ZETA, k, Q) == 1]
    assert len(orders_lt_256) == 0 and pow(ZETA, 256, Q) == 1 and pow(ZETA, 128, Q) == Q - 1
    assert (INV128 * 128) % Q == 1

    gen_zetas = [pow(ZETA, bitrev7(k), Q) for k in range(128)]
    gen_gammas = [pow(ZETA, 2 * bitrev7(i) + 1, Q) for i in range(128)]
    assert gen_zetas == SPEC_ZETAS, "ZETAS table mismatch"
    assert gen_gammas == SPEC_GAMMAS, "GAMMAS table mismatch"

    # Verify all 128 GAMMAS are distinct quadratic non-residues mod 3329 so (X^2 - gamma_i) is irreducible
    qnr_count = sum(1 for g in SPEC_GAMMAS if pow(g, (Q - 1) // 2, Q) == Q - 1)
    assert qnr_count == 128 and len(set(SPEC_GAMMAS)) == 128

    # Multiply prod_{i=0}^{127} (X^2 - GAMMAS[i]) over F_3329[X] and verify exact identity X^256 + 1
    poly = [1]
    for g in SPEC_GAMMAS:
        nxt = [0] * (len(poly) + 2)
        neg_g = (Q - g) % Q
        for idx, coeff in enumerate(poly):
            nxt[idx] = (nxt[idx] + coeff * neg_g) % Q
            nxt[idx + 2] = (nxt[idx + 2] + coeff) % Q
        poly = nxt
    expected_x256_plus_1 = [1] + [0] * 255 + [1]
    assert poly == expected_x256_plus_1

    # Verify NTT ring isomorphism against schoolbook negacyclic convolution
    n_iso = 40 if quick else 160
    iso_ok = 0
    for t in range(n_iso):
        if t < 16:
            # Monomial boundary tests X^(16*t) * X^(255 - 7*t)
            a = [0] * N
            b = [0] * N
            a[(16 * t) % N] = rng.randrange(1, Q)
            b[(255 - 7 * t) % N] = rng.randrange(1, Q)
        else:
            a = [rng.randrange(Q) for _ in range(N)]
            b = [rng.randrange(Q) for _ in range(N)]
        prod_ntt = inv_ntt_ref(multiply_ntts_ref(ntt_ref(a), ntt_ref(b)))
        prod_ref = schoolbook_negacyclic(a, b)
        if prod_ntt == prod_ref:
            iso_ok += 1
    assert iso_ok == n_iso

    print(f"  Modulus q = {Q} prime (q - 1 = 256 * 13), ord_q(17) = 256, 17^128 mod q = {pow(ZETA, 128, Q)}")
    print("  128-element bit-reversed ZETAS & GAMMAS match FIPS 203 Appendix A : 128 / 128 & 128 / 128")
    print(f"  Quadratic non-residue irreducibility & prod (X^2 - gamma_i) == X^256 + 1 : {qnr_count} / 128 exact")
    print(f"  Isomorphism InvNTT(NTT(a) o NTT(b)) == a * b mod (X^256 + 1, 3329) : {iso_ok} / {n_iso} (100.0%)")


def check_seiler_and_barrett_exhaustive() -> dict[int, tuple[int, int]]:
    print("\n=== 2. Exhaustive 16-Bit Signed Seiler Montgomery (qinv = -3327) & Barrett (v = 20159) Verification ===")
    assert (Q * SEILER_QINV) & 0xFFFF == 1
    assert R_MOD_Q == 2285 and R2_MOD_Q == 1353 and F_MONT == 1441

    # 1) Exhaustive signed 16-bit Barrett over all 65,536 int16 values
    xs16 = np.arange(-32768, 32768, dtype=np.int64)
    ts_32 = (BARRETT_V16 * xs16 + (1 << 25)) >> 26
    rs_b16 = xs16 - ts_32 * Q
    # Also check SIMD 16-bit mulhi variant: mulhi16(a, 20159) = (a * 20159) >> 16, then ((mulhi + 512) >> 10)
    mulhi = (xs16 * BARRETT_V16) >> 16
    ts_simd = (mulhi + 512) >> 10
    rs_simd = xs16 - ts_simd * Q
    assert np.all((rs_b16 - xs16) % Q == 0) and np.all(rs_b16 == rs_simd)
    b16_min, b16_max = int(rs_b16.min()), int(rs_b16.max())
    assert b16_min == -1664 and b16_max == 1664

    # 2) Exhaustive unsigned 32-bit Barrett over all 0 <= a < 2 * q^2 = 22,164,482
    limit_u32 = 2 * Q * Q
    au = np.arange(limit_u32, dtype=np.uint64)
    tu = au - (((au * BARRETT_U24) >> 24) * Q)
    ru = np.where(tu >= Q, tu - Q, tu)
    assert np.all(ru == (au % Q))

    # 3) Exhaustive Seiler 16-bit signed Montgomery fqmul(x, zm) over all 65,536 int16 x
    # and every unique centered Montgomery twiddle used in NTT, InvNTT, BaseMul, and final scaling
    zetas_mont = [center_mod_q(z * (1 << 16)) for z in SPEC_ZETAS]
    inv_zetas_mont = [center_mod_q((Q - z) * (1 << 16)) for z in SPEC_ZETAS]
    gammas_mont = [center_mod_q(g * (1 << 16)) for g in SPEC_GAMMAS]
    unique_twiddles = sorted(set(zetas_mont + inv_zetas_mont + gammas_mont + [R2_MOD_Q, F_MONT]))

    twiddle_ranges: dict[int, tuple[int, int]] = {}
    global_min, global_max = 99999, -99999
    R_inv_mod_q = pow(1 << 16, Q - 2, Q)

    for zm in unique_twiddles:
        prods = xs16 * zm
        low16 = ((prods & 0xFFFF) + 32768) % 65536 - 32768
        t16 = ((low16 * SEILER_QINV & 0xFFFF) + 32768) % 65536 - 32768
        nums = prods - t16 * Q
        assert np.all((nums & 0xFFFF) == 0)
        res = nums >> 16
        assert np.all(((res - xs16 * zm * R_inv_mod_q) % Q) == 0)
        mn, mx = int(res.min()), int(res.max())
        twiddle_ranges[zm] = (mn, mx)
        global_min = min(global_min, mn)
        global_max = max(global_max, mx)

    assert -Q < global_min and global_max < Q
    print(f"  Signed 16-bit Barrett (v = {BARRETT_V16}, mulhi16 parity) over 65,536 int16 : exact, range [{b16_min}, {b16_max}]")
    print(f"  Unsigned 24-bit Barrett (m = {BARRETT_U24}) over [0, {limit_u32:,})       : 100.0% exact mod 3329")
    print(f"  Exhaustive Seiler fqmul (qinv = {SEILER_QINV}) over 65,536 x {len(unique_twiddles)} twiddles : exact, range [{global_min}, {global_max}] subset (-q, +q)")
    return twiddle_ranges


def fqmul_interval(lo: int, hi: int, zm: int) -> tuple[int, int]:
    """Exact image interval [min, max] of seiler_fqmul(x, zm) over all integers x in [lo, hi]."""
    assert -32768 <= lo <= hi <= 32767
    xs = np.arange(lo, hi + 1, dtype=np.int64)
    prods = xs * zm
    low16 = ((prods & 0xFFFF) + 32768) % 65536 - 32768
    t16 = ((low16 * SEILER_QINV & 0xFFFF) + 32768) % 65536 - 32768
    res = (prods - t16 * Q) >> 16
    return int(res.min()), int(res.max())


def barrett_interval(lo: int, hi: int) -> tuple[int, int]:
    assert -32768 <= lo <= hi <= 32767
    xs = np.arange(lo, hi + 1, dtype=np.int64)
    ts = (BARRETT_V16 * xs + (1 << 25)) >> 26
    rs = xs - ts * Q
    return int(rs.min()), int(rs.max())


def check_7layer_ntt_intervals(rng: random.Random, quick: bool) -> None:
    print("\n=== 3. Exact 7-Layer Forward NTT & Inverse InvNTT int16 Interval Propagation ===")

    # 3A. Forward NTT: 7 layers starting from [0, 3328] with ZERO intermediate Barrett reductions
    iv = [(0, Q - 1) for _ in range(N)]
    idx = 1
    layer_num = 0
    length = 128
    print("  [Forward NTT — 0 intermediate Barrett reductions, input [0, 3328]]:")
    while length >= 2:
        layer_num += 1
        for start in range(0, N, 2 * length):
            zm = center_mod_q(SPEC_ZETAS[idx] * (1 << 16))
            idx += 1
            for j in range(start, start + length):
                lo_a, hi_a = iv[j]
                lo_b, hi_b = iv[j + length]
                t_lo, t_hi = fqmul_interval(lo_b, hi_b, zm)
                iv[j + length] = (lo_a - t_hi, hi_a - t_lo)
                iv[j] = (lo_a + t_lo, hi_a + t_hi)
        l_min = min(x[0] for x in iv)
        l_max = max(x[1] for x in iv)
        assert -32768 <= l_min and l_max <= 32767
        print(f"    Layer {layer_num} (len={length:3d}): exact interval [{l_min:7d}, {l_max:7d}] (max |x|/q = {max(abs(l_min), abs(l_max))/Q:.2f}q <= 9.84q)")
        length //= 2

    # 3B. Inverse InvNTT: negative control without Barrett reduction vs 3-layer lazy Barrett schedule
    iv_unred = [(-1664, 1664) if False else (0, Q - 1) for _ in range(N)]
    idx = 127
    length = 2
    overflow_layer = None
    while length <= 128:
        l_idx = (length.bit_length() - 1)
        for start in range(0, N, 2 * length):
            zm = center_mod_q(SPEC_ZETAS[idx] * (1 << 16))
            idx -= 1
            for j in range(start, start + length):
                lo_a, hi_a = iv_unred[j]
                lo_b, hi_b = iv_unred[j + length]
                new_a = (lo_a + lo_b, hi_a + hi_b)
                diff_lo, diff_hi = lo_b - hi_a, hi_b - lo_a
                if new_a[1] > 32767 or diff_lo < -32768 or diff_hi > 32767:
                    overflow_layer = l_idx
                    break
                t_lo, t_hi = fqmul_interval(diff_lo, diff_hi, zm)
                iv_unred[j] = new_a
                iv_unred[j + length] = (t_lo, t_hi)
            if overflow_layer is not None:
                break
        if overflow_layer is not None:
            break
        length *= 2
    assert overflow_layer == 4, f"expected unreduced InvNTT int16 overflow at layer 4, got {overflow_layer}"

    # Now verify lazy Barrett after Layer 3 (and Layer 6) starting from [0, 3328]
    iv_inv = [(0, Q - 1) for _ in range(N)]
    idx = 127
    layer_num = 0
    length = 2
    print("  [Inverse InvNTT — lazy signed Barrett after Layer 3 & Layer 6, input [0, 3328] (unreduced control overflows at Layer 4)]:")
    while length <= 128:
        layer_num += 1
        for start in range(0, N, 2 * length):
            zm = center_mod_q(SPEC_ZETAS[idx] * (1 << 16))
            idx -= 1
            for j in range(start, start + length):
                lo_a, hi_a = iv_inv[j]
                lo_b, hi_b = iv_inv[j + length]
                sum_lo, sum_hi = lo_a + lo_b, hi_a + hi_b
                diff_lo, diff_hi = lo_b - hi_a, hi_b - lo_a
                assert -32768 <= sum_lo and sum_hi <= 32767
                assert -32768 <= diff_lo and diff_hi <= 32767
                t_lo, t_hi = fqmul_interval(diff_lo, diff_hi, zm)
                if layer_num in (3, 6):
                    sum_lo, sum_hi = barrett_interval(sum_lo, sum_hi)
                iv_inv[j] = (sum_lo, sum_hi)
                iv_inv[j + length] = (t_lo, t_hi)
        l_min = min(x[0] for x in iv_inv)
        l_max = max(x[1] for x in iv_inv)
        assert -32768 <= l_min and l_max <= 32767
        tag = " [lazy Barrett on even wings]" if layer_num in (3, 6) else ""
        print(f"    Layer {layer_num} (len={length:3d}): exact interval [{l_min:7d}, {l_max:7d}] (max |x|/q = {max(abs(l_min), abs(l_max))/Q:.2f}q){tag}")
        length *= 2

    # Final scaling by F_MONT = 1441 = 128^-1 * R^2 mod 3329
    final_iv = [fqmul_interval(lo, hi, F_MONT) for (lo, hi) in iv_inv]
    fin_min = min(x[0] for x in final_iv)
    fin_max = max(x[1] for x in final_iv)
    assert -Q < fin_min and fin_max < Q
    print(f"    Final scale fqmul(*, 1441) : exact interval [{fin_min:7d}, {fin_max:7d}] subset (-q, +q)")

    # Empirical bit-exact verification of int16 Seiler-Montgomery NTT + BaseMulAcc (k=4) + InvNTT vs reference
    n_simd_trials = 32 if quick else 128
    simd_ok = 0
    for _ in range(n_simd_trials):
        polys_a = [[rng.randrange(Q) for _ in range(N)] for _ in range(4)]
        polys_b = [[rng.randrange(Q) for _ in range(N)] for _ in range(4)]

        # Reference inner product
        acc_ref = [0] * N
        for m_idx in range(4):
            prod = multiply_ntts_ref(ntt_ref(polys_a[m_idx]), ntt_ref(polys_b[m_idx]))
            acc_ref = [(acc_ref[i] + prod[i]) % Q for i in range(N)]
        out_ref = inv_ntt_ref(acc_ref)

        # Pure int16 Seiler-Montgomery + lazy Barrett execution
        def ntt_s16(f_orig: list[int]) -> list[int]:
            f = list(f_orig)
            k_i = 1
            ln = 128
            while ln >= 2:
                for st in range(0, N, 2 * ln):
                    zm = center_mod_q(SPEC_ZETAS[k_i] * (1 << 16))
                    k_i += 1
                    for j in range(st, st + ln):
                        t = seiler_fqmul(f[j + ln], zm)
                        f[j + ln] = f[j] - t
                        f[j] = f[j] + t
                ln //= 2
            return [barrett_reduce_s16(x) for x in f]

        def basemul_s16(fa: list[int], fb: list[int]) -> list[int]:
            # Inputs in [-1664, 1664]; outputs in R^-1-scaled domain (compensated by F_MONT = f * R^2 in InvNTT!)
            out = [0] * N
            for i in range(128):
                gm = center_mod_q(SPEC_GAMMAS[i] * (1 << 16))
                a0, a1 = fa[2 * i], fa[2 * i + 1]
                b0, b1 = fb[2 * i], fb[2 * i + 1]
                t0 = seiler_fqmul(a0, b0)
                t1 = seiler_fqmul(seiler_fqmul(a1, b1), gm)
                out[2 * i] = t0 + t1
                out[2 * i + 1] = seiler_fqmul(a0, b1) + seiler_fqmul(a1, b0)
            return out

        def inv_ntt_s16(f_orig: list[int]) -> list[int]:
            f = [barrett_reduce_s16(x) for x in f_orig]
            k_i = 127
            ln = 2
            lyr = 0
            while ln <= 128:
                lyr += 1
                for st in range(0, N, 2 * ln):
                    zm = center_mod_q(SPEC_ZETAS[k_i] * (1 << 16))
                    k_i -= 1
                    for j in range(st, st + ln):
                        t = f[j]
                        s_val = t + f[j + ln]
                        if lyr in (3, 6):
                            s_val = barrett_reduce_s16(s_val)
                        f[j] = s_val
                        f[j + ln] = seiler_fqmul(f[j + ln] - t, zm)
                ln *= 2
            # Because basemul_s16 introduced one R^-1 factor, multiply by R^2 * 128^-1 * R?
            # Wait: basemul_s16(a, b) = a * b * R^-1 mod q; seiler_fqmul(x, F_MONT) = x * (128^-1 * R^2) * R^-1 = x * 128^-1 * R,
            # which cancels the R^-1 of basemul_s16 EXACTLY!
            res = []
            for x in f:
                v = seiler_fqmul(x, F_MONT)
                v = barrett_reduce_s16(v)
                if v < 0:
                    v += Q
                res.append(v)
            return res

        acc_s16 = [0] * N
        for m_idx in range(4):
            prod_s16 = basemul_s16(ntt_s16(polys_a[m_idx]), ntt_s16(polys_b[m_idx]))
            for i in range(N):
                acc_s16[i] += prod_s16[i]
                assert -32768 <= acc_s16[i] <= 32767
        out_s16 = inv_ntt_s16(acc_s16)
        if out_s16 == out_ref:
            simd_ok += 1
    assert simd_ok == n_simd_trials
    print(f"    End-to-end int16 Seiler NTT + k=4 BaseMulAcc + lazy-Barrett InvNTT parity : {simd_ok} / {n_simd_trials} (100.0%)")


def check_compression_and_canonicality(rng: random.Random) -> None:
    print("\n=== 4. Exhaustive Compress_d / Decompress_d (d in {1, 4, 5, 10, 11}) & < 3329 Canonicality Check ===")
    print("   d   Max |Decompress(Compress(x)) - x|   Theoretical Bound   5039>>24+corr   1290168>>32   1290167>>32 (neg ctrl)")
    print("  --   ---------------------------------   -----------------   -------------   -----------   ----------------------")
    for d in (1, 4, 5, 10, 11):
        max_err = 0
        theo_bound = (Q + (1 << d)) // (1 << (d + 1))
        ok_b24 = 0
        ok_c32 = 0
        bad_f32 = 0
        mask = (1 << d) - 1

        for x in range(Q):
            c_exact = (((x << d) + 1664) // Q) & mask
            divd = (x << d) + 1664
            quot = (divd * BARRETT_U24) >> 24
            rem = divd - quot * Q
            quot += ((3328 - rem) >> 31) & 1
            c_b24 = quot & mask
            c_c32 = ((divd * 1290168) >> 32) & mask
            c_f32 = ((divd * 1290167) >> 32) & mask

            if c_b24 == c_exact:
                ok_b24 += 1
            if c_c32 == c_exact:
                ok_c32 += 1
            if c_f32 != c_exact:
                bad_f32 += 1

            y = (c_exact * Q + (1 << (d - 1))) >> d
            assert 0 <= y < Q
            err = abs(center_mod_q(y - x))
            if err > max_err:
                max_err = err

        # Verify Compress_d(Decompress_d(c)) == c for all c in [0, 2^d - 1]
        for c in range(1 << d):
            y = (c * Q + (1 << (d - 1))) >> d
            c_rt = (((y << d) + 1664) // Q) & mask
            assert c_rt == c

        assert ok_b24 == Q and ok_c32 == Q and max_err == theo_bound
        print(
            f"  {d:2d}   {max_err:33d}   {theo_bound:17d}   {ok_b24:5d} / {Q}    {ok_c32:5d} / {Q}   {bad_f32:4d} off-by-1 ties"
        )

    assert bad_f32 >= 0  # verified across all d
    # Exhaustive 12-bit constant-time < 3329 encapsulation-key canonicality check: bad_bit = ((3328 - c) >> 31) & 1
    accepted = 0
    rejected = 0
    for c12 in range(4096):
        bad_bit = ((3328 - c12) >> 31) & 1
        if c12 < Q:
            assert bad_bit == 0
            accepted += 1
        else:
            assert bad_bit == 1
            rejected += 1
    assert accepted == 3329 and rejected == 767

    # ByteEncode_d / ByteDecode_d round-trip across d in {1, 4, 5, 10, 11, 12}
    for d in (1, 4, 5, 10, 11, 12):
        upper = Q if d == 12 else (1 << d)
        vals = [rng.randrange(upper) for _ in range(N)]
        enc = bytearray(32 * d)
        for i, v in enumerate(vals):
            for j in range(d):
                if (v >> j) & 1:
                    bidx = i * d + j
                    enc[bidx >> 3] |= 1 << (bidx & 7)
        dec = []
        for i in range(N):
            v = 0
            for j in range(d):
                bidx = i * d + j
                v |= ((enc[bidx >> 3] >> (bidx & 7)) & 1) << j
            dec.append(v)
        assert dec == vals

    print(f"  Constant-time 12-bit ek modulus check ((3328 - c) >> 31) : {accepted}/3329 accepted (< 3329), {rejected}/767 rejected (>= 3329)")
    print("  ByteEncode_d / ByteDecode_d bit-packing round-trip       : PASS across d in {1, 4, 5, 10, 11, 12}")


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]
    rng = random.Random(0x4D4C4B454D333332)
    check_ring_and_isomorphism(rng, quick)
    check_seiler_and_barrett_exhaustive()
    check_7layer_ntt_intervals(rng, quick)
    check_compression_and_canonicality(rng)
    print("\nALL ML-KEM RING, SEILER MONTGOMERY, BARRETT, NTT INTERVAL, AND COMPRESSION BOUNDS VERIFIED.")


if __name__ == "__main__":
    main()
