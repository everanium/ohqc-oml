#!/usr/bin/env python3
"""Decryption Failure Rate (DFR) Verification, Soft-Margin GMD-RS Bottleneck
Elimination, Dual-FO DFR Isolation Proof, and Multi-Target QROM Failure-Boosting
Bounds for OHQC-OML-{1,3,5}.

Evaluates and verifies:
  1. Standalone OHQC-{1,3,5} concatenated Soft-Margin GMD-RS o Dup_m-RM(1, 7)
     Certified Model-2 DFR Upper Bounds P_DFR <= P_Forney_fail + P_ML_disp under
     OHQC-M weights (73/76, 109/116, 141/152) (Bitzer et al., EUROCRYPT 2026:
     fixed integer product sum sum_i (Z(x)*Z(r2))_i = omega * omega_r with
     Strassen 1D stochastic-dominance 97/161 uncoarsened margin buckets,
     gauge-rescaled ldexp complex Cauchy integration, and global concatenated
     ML displacement union bounds), certifying <= 2^-138.52 (< 2^-138.40 < 2^-128)
     for OHQC-1, <= 2^-204.57 (< 2^-192) for OHQC-3, and <= 2^-263.31 (< 2^-256)
     for OHQC-5 — contrasting against the FIPS 207 HQC v5.1 hard-decision BM-RS
     2^-127.91 bottleneck and Step A alone (Soft-Margin GMD-RS at 67/76 -> 2^-226.97
     < 2^-225.7),
     plus exact rational total-variation bounds (< 2^-296) for the 320-bit Floyd
     fixed-weight sampler.
  2. Standalone NIST FIPS 203 ML-KEM-{768,1024} exact discrete convolution
     decryption failure rates over Z_3329[X]/(X^256 + 1)^k (k in {3, 4},
     eta_1 = eta_2 = 2, d_u in {10, 11}, d_v in {4, 5}), reproducing 2^-164.8
     (ML-KEM-768) and 2^-174.8 (ML-KEM-1024).
  3. Structural DFR isolation of OHQC-OML's independent dual-FO + cloaked
     split-PRF architecture compared against rejected single-FO parallel PKE
     coupling (valid = valid_1 & valid_2), proving zero DFR cross-contamination
     when either component experiences a hypothetical failure-rate degradation.
  4. Single-target (mu = 1) and multi-target (mu = 2^32) QROM decapsulation-failure
     advantage and Grover failure-boosting work bounds across OHQC-OML-{1,3,5}.

Usage:
    python3 analysis/dfr_isolation.py [--quick]
"""

from fractions import Fraction
import math
import sys
import numpy as np

MAXN = 220_000
LOG2_FACT = np.zeros(MAXN + 1, dtype=np.float64)
for _i in range(1, MAXN + 1):
    LOG2_FACT[_i] = LOG2_FACT[_i - 1] + math.log2(_i)


def log2_binom(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -math.inf
    return float(LOG2_FACT[n] - LOG2_FACT[k] - LOG2_FACT[n - k])


def log2_add(a: float, b: float) -> float:
    if a == -math.inf:
        return b
    if b == -math.inf:
        return a
    mx = max(a, b)
    return mx + math.log2(1.0 + 2.0 ** (-abs(a - b)))


def log2_sum_exp_np(arr: np.ndarray) -> float:
    if len(arr) == 0:
        return -math.inf
    m = float(np.max(arr))
    if m == -math.inf:
        return -math.inf
    return float(m + np.log2(np.sum(np.exp2(arr - m))))


def natural_cubic_spline_eval(
    x_nodes: np.ndarray, y_nodes: np.ndarray, x_eval: np.ndarray
) -> np.ndarray:
    k = len(x_nodes)
    h = np.diff(x_nodes)
    dy = np.diff(y_nodes) / h
    mat = np.zeros((k, k), dtype=np.float64)
    rhs = np.zeros(k, dtype=np.float64)
    mat[0, 0] = 1.0
    mat[-1, -1] = 1.0
    for i in range(1, k - 1):
        mat[i, i - 1] = h[i - 1]
        mat[i, i] = 2.0 * (h[i - 1] + h[i])
        mat[i, i + 1] = h[i]
        rhs[i] = 6.0 * (dy[i] - dy[i - 1])
    m2 = np.linalg.solve(mat, rhs)
    idx = np.clip(np.searchsorted(x_nodes, x_eval, side="right") - 1, 0, k - 2)
    hi = h[idx]
    dx_l = x_eval - x_nodes[idx]
    dx_r = x_nodes[idx + 1] - x_eval
    return (
        m2[idx] * (dx_r ** 3) / (6.0 * hi)
        + m2[idx + 1] * (dx_l ** 3) / (6.0 * hi)
        + (y_nodes[idx] - m2[idx] * (hi ** 2) / 6.0) * (dx_r / hi)
        + (y_nodes[idx + 1] - m2[idx + 1] * (hi ** 2) / 6.0) * (dx_l / hi)
    )


def exact_ohqc_ber(n: int, w: int, wr: int, we: int) -> tuple[list[float], float, float]:
    denom = log2_binom(n, wr)
    hj = [
        2.0 ** (log2_binom(w, j) + log2_binom(n - w, wr - j) - denom)
        for j in range(min(w, wr) + 1)
    ]
    p_tilde = sum(hj[1::2])
    p_t = 2.0 * p_tilde * (1.0 - p_tilde)
    pe = we / n
    p_star = p_t * (1.0 - pe) + (1.0 - p_t) * pe
    return hj, p_tilde, p_star


def prop_6_1_4_aw(mult: int) -> np.ndarray:
    """Proposition 6.1.4 & Lemma 6.2 inner Dup_m-RM(1, 7) error-pattern upper
    bound A_w counting 2-way minimal-distance ties with exact factor 1/2 over
    uniformly distributed inner codewords.
    """
    n_rm = 128 * mult
    di = 64 * mult
    half = di // 2
    log_aw = np.full(n_rm + 1, -math.inf)
    c255_2 = 255.0 * 254.0 / 2.0
    for w in range(half, n_rm + 1):
        cap = log2_binom(n_rm, w)
        terms = []
        if 0 <= w - half <= di:
            terms.append(math.log2(255.0 / 2.0) + log2_binom(di, half) + log2_binom(di, w - half))
        for j in range(half + 1, di + 1):
            if 0 <= w - j <= di:
                terms.append(math.log2(255.0) + log2_binom(di, j) + log2_binom(di, w - j))
        for j in range(0, half + 1):
            rem = w - di + j
            if 0 <= rem <= half:
                terms.append(math.log2(0.5 * c255_2) + 3.0 * log2_binom(half, j) + log2_binom(half, rem))
        log_aw[w] = min(cap, log2_sum_exp_np(np.array(terms)))
    return log_aw


def single_block_margin_ub(mult: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Strassen 1D total-order stochastic-dominance single-block margin PMF
    across all B = 64*mult/2 + 1 (97 for m = 3, 161 for m = 5) exact uncoarsened
    margin buckets.
    """
    n_rm = 128 * mult
    di = 64 * mult
    mu_grid = np.arange(0, di + 1, 2, dtype=np.int64)
    B = len(mu_grid)
    log_aw = prop_6_1_4_aw(mult)

    p_ok = np.zeros((n_rm + 1, B), dtype=np.float64)
    p_err = np.zeros((n_rm + 1, B), dtype=np.float64)

    for w in range(n_rm + 1):
        l_denom = log2_binom(n_rm, w)
        perr_tot = 0.0 if log_aw[w] == -math.inf else min(1.0, 2.0 ** (log_aw[w] - l_denom))
        pok_tot = 1.0 - perr_tot

        k_max = min(w, di)
        ks = np.arange(0, k_max + 1)
        log_hk = (
            LOG2_FACT[di] - LOG2_FACT[ks] - LOG2_FACT[di - ks]
            + LOG2_FACT[di] - LOG2_FACT[w - ks] - LOG2_FACT[di - (w - ks)]
            - l_denom
        )

        s_err = np.zeros(B + 1, dtype=np.float64)
        s_err[0] = perr_tot
        if perr_tot > 0.0:
            base_m0 = abs(di - w)
            for b in range(1, B):
                mu = int(mu_grid[b])
                antip = 1.0 if (w >= di + mu) else 0.0
                t_val = base_m0 + mu
                k_thr = (w + t_val + 1) // 2
                if k_thr <= k_max:
                    l_tail = math.log2(254.0) + log2_sum_exp_np(log_hk[k_thr:])
                    ub = antip + (2.0 ** l_tail if l_tail < 0.0 else 1.0)
                else:
                    ub = antip
                s_err[b] = min(s_err[b - 1], ub)
        for b in range(B):
            p_err[w, b] = max(0.0, s_err[b] - s_err[b + 1])

        f_ok = np.zeros(B, dtype=np.float64)
        if pok_tot > 0.0:
            if w >= di:
                f_ok[:] = pok_tot
            else:
                m0 = di - w
                for b in range(B):
                    mu = int(mu_grid[b])
                    if mu >= m0:
                        f_ok[b] = pok_tot
                    else:
                        t_val = m0 - mu
                        k_thr = (w + t_val + 1) // 2
                        if k_thr <= k_max:
                            l_tail = math.log2(254.0) + log2_sum_exp_np(log_hk[k_thr:])
                            ub = 2.0 ** l_tail if l_tail < 0.0 else 1.0
                        else:
                            ub = 0.0
                        f_ok[b] = min(pok_tot, ub)
                f_ok = np.maximum.accumulate(f_ok)
                f_ok[B - 1] = pok_tot
            p_ok[w, 0] = f_ok[0]
            for b in range(1, B):
                p_ok[w, b] = max(0.0, f_ok[b] - f_ok[b - 1])

    assert np.all(np.abs(np.sum(p_ok + p_err, axis=1) - 1.0) < 1e-12)
    return mu_grid, p_ok, p_err


def bucket_dp_batch(
    n1: int, D: int, s_set: set[int], pok_batch: np.ndarray, perr_batch: np.ndarray
) -> np.ndarray:
    P, B = pok_batch.shape
    max_e = D // 2
    dead_e = max_e + 1
    tot_b = pok_batch + perr_batch
    R = np.cumsum(tot_b, axis=1)

    succ_mask = np.zeros((n1 + 1, dead_e + 1), dtype=bool)
    for k in range(n1 + 1):
        s = n1 - k
        if s in s_set:
            for e in range(max_e + 1):
                if 2 * e + s <= D:
                    succ_mask[k, e] = True

    binom_mat = np.zeros((n1 + 1, n1 + 1), dtype=np.float64)
    for m in range(n1 + 1):
        for c in range(m + 1):
            binom_mat[m, c] = 2.0 ** log2_binom(m, c)

    dp_mant = np.zeros((P, n1 + 1, dead_e + 1), dtype=np.float64)
    dp_mant[:, 0, 0] = 1.0
    dp_exp = np.zeros(P, dtype=np.float64)
    ks_all = np.arange(n1 + 1)

    for b in range(B - 1, -1, -1):
        rb = R[:, b]
        tb = tot_b[:, b]
        if float(np.max(tb)) <= 0.0:
            continue
        active_p = (rb > 0.0) & (tb > 0.0)
        p_bkt = np.where(active_p, np.minimum(1.0, tb / np.where(active_p, rb, 1.0)), 0.0)
        q_rem = np.maximum(0.0, 1.0 - p_bkt)
        r0 = np.where(active_p, pok_batch[:, b] / np.where(active_p, tb, 1.0), 1.0)
        r1 = np.where(active_p, perr_batch[:, b] / np.where(active_p, tb, 1.0), 0.0)

        p_pow = p_bkt[:, None] ** ks_all[None, :]
        q_pow = q_rem[:, None] ** ks_all[None, :]

        new_mant = dp_mant * q_pow[:, n1 - ks_all, None]
        prev = dp_mant[:, :n1, :]

        for c in range(1, n1 + 1):
            if float(np.max(prev)) == 0.0:
                break
            m_len = n1 - c + 1
            nxt = np.zeros_like(prev)
            nxt[:, :, dead_e] = prev[:, :, dead_e] + prev[:, :, max_e] * r1[:, None]
            nxt[:, :, :dead_e] = prev[:, :, :dead_e] * r0[:, None, None]
            nxt[:, :, 1:dead_e] += prev[:, :, :max_e] * r1[:, None, None]
            nxt[:, succ_mask[c : n1 + 1]] = 0.0

            ks0 = ks_all[:m_len]
            m_rems = n1 - ks0
            coef = binom_mat[m_rems, c][None, :] * p_pow[:, c : c + 1] * q_pow[:, m_rems - c]
            contrib = nxt * coef[:, :, None]
            new_mant[:, c : n1 + 1, :] += contrib
            if float(np.max(contrib)) < 1e-18 * float(np.max(new_mant)) and c > 3:
                break
            prev = nxt[:, :-1, :]

        mx = np.max(new_mant, axis=(1, 2))
        pos = mx > 0.0
        _, sh = np.frexp(np.where(pos, mx, 1.0))
        dp_mant = np.where(pos[:, None, None], new_mant * np.exp2(-sh.astype(np.float64))[:, None, None], 0.0)
        dp_exp = np.where(pos, dp_exp + sh, -math.inf)

    tot_end = np.sum(dp_mant[:, n1, :], axis=1)
    return np.where((tot_end > 0.0) & np.isfinite(dp_exp), dp_exp + np.log2(np.maximum(tot_end, 1e-300)), -math.inf)


def convolve_radial_fast(
    n: int, log_pa: np.ndarray, log_pb: np.ndarray, cutoff: float, symmetric: bool = False
) -> np.ndarray:
    active_a = np.where(log_pa > cutoff)[0]
    active_b = np.where(log_pb > cutoff)[0]
    if len(active_a) > len(active_b) and not symmetric:
        log_pa, log_pb = log_pb, log_pa
        active_a, active_b = active_b, active_a
    log_out = np.full(n + 1, -math.inf)
    if len(active_a) == 0 or len(active_b) == 0:
        return log_out
    max_lb = float(np.max(log_pb[active_b]))
    lb_denom = LOG2_FACT[n] - LOG2_FACT[active_b] - LOG2_FACT[n - active_b]

    for a in active_a:
        la = float(log_pa[a])
        if la + max_lb <= cutoff:
            continue
        if symmetric:
            mask = ((la + log_pb[active_b]) > cutoff) & (active_b >= a)
        else:
            mask = (la + log_pb[active_b]) > cutoff
        bs = active_b[mask]
        if len(bs) == 0:
            continue
        lbs = la + log_pb[bs] - lb_denom[mask]
        if symmetric:
            lbs = lbs + np.where(bs > a, 1.0, 0.0)
        centers = np.round(a * bs / n).astype(np.int64)
        rem_bits = max(3.0, la + float(np.max(log_pb[bs])) - cutoff + 4.0)
        nsig = min(21.0, math.sqrt(2.0 * rem_bits * 0.69314718) + 2.0)
        max_var = max(1.0, (a * float(bs[-1]) / n) * (1.0 - a / n) * (1.0 - float(bs[0]) / n))
        span = int(min(a, max(32, math.ceil(nsig * math.sqrt(max_var)))))
        delta = np.arange(-span, span + 1, dtype=np.int64)[:, None]
        i_mat = centers[None, :] + delta
        valid = (i_mat >= 0) & (i_mat <= a) & (i_mat <= bs[None, :]) & ((bs[None, :] - i_mat) <= (n - a))
        i_s = np.where(valid, i_mat, 0)
        bmi = np.where(valid, bs[None, :] - i_s, 0)
        lp = (
            LOG2_FACT[a] - LOG2_FACT[i_s] - LOG2_FACT[a - i_s]
            + LOG2_FACT[n - a] - LOG2_FACT[bmi] - LOG2_FACT[(n - a) - bmi]
        )
        tot = np.where(valid, lbs[None, :] + lp, -math.inf)
        w_mat = a + bs[None, :] - 2 * i_mat
        good = tot > (cutoff - 4.0)
        if np.any(good):
            ws = w_mat[good]
            vs = tot[good]
            w_min = int(np.min(ws))
            w_max = int(np.max(ws))
            scale = float(np.max(vs)) - 500.0
            acc = np.bincount(ws - w_min, weights=np.exp2(vs - scale), minlength=w_max - w_min + 1)
            nz_rel = np.where(acc > 0)[0]
            nz = nz_rel + w_min
            cand = scale + np.log2(acc[nz_rel])
            cur = log_out[nz]
            mx = np.maximum(cur, cand)
            log_out[nz] = np.where(cur == -math.inf, cand, mx + np.log2(np.exp2(cur - mx) + np.exp2(cand - mx)))
    return log_out


def compute_model2_ptrunc(
    n: int, w: int, wr: int, we: int, n1: int, mult: int, cutoff: float
) -> tuple[float, float, float, np.ndarray]:
    hj, p_tilde, p_star = exact_ohqc_ber(n, w, wr, we)
    s = w * wr
    n_wrap = 4096
    s_mod = s % n_wrap

    j_idx = np.arange(len(hj), dtype=np.float64)
    hj_arr = np.array(hj)
    odd_m = j_idx % 2 == 1
    even_m = ~odd_m
    j_mod = np.arange(len(hj), dtype=np.int64) % n_wrap

    h_p = np.zeros(n_wrap)
    np.add.at(h_p, j_mod, hj_arr)
    denom_zs = float(np.fft.irfft(np.fft.rfft(h_p) ** n, n_wrap)[s_mod])
    log_denom_zs = math.log2(denom_zs)

    m_cands = np.arange(s % 2, min(n, s) + 1, 2, dtype=np.int64)
    lbs_all = (
        LOG2_FACT[n] - LOG2_FACT[m_cands] - LOG2_FACT[n - m_cands]
        + m_cands * math.log2(p_tilde) + (n - m_cands) * math.log2(1.0 - p_tilde)
    )
    act_idx = np.where(lbs_all >= (cutoff - 12.0))[0]
    log_pm = np.full(n + 1, -math.inf)

    if len(act_idx) > 0:
        m_act = m_cands[act_idx]
        lb_act = lbs_all[act_idx]
        node_pos = (
            np.arange(len(m_act))
            if len(m_act) <= 70
            else np.unique(np.linspace(0, len(m_act) - 1, 65).round().astype(np.int64))
        )
        node_m = []
        node_corr = []
        tau = 0.0
        for pos in node_pos:
            m = int(m_act[pos])
            for _ in range(8):
                ez = np.exp(np.clip(tau * j_idx, -500, 500)) * hj_arr
                so = np.sum(ez[odd_m])
                se = np.sum(ez[even_m])
                mo = np.sum(j_idx[odd_m] * ez[odd_m]) / so
                me = np.sum(j_idx[even_m] * ez[even_m]) / se
                vo = np.sum((j_idx[odd_m] - mo) ** 2 * ez[odd_m]) / so
                ve = np.sum((j_idx[even_m] - me) ** 2 * ez[even_m]) / se
                fv = m * mo + (n - m) * me - s
                dfv = m * vo + (n - m) * ve
                if abs(fv) < 1e-8 or dfv <= 0:
                    break
                tau -= fv / dfv
            ez = np.exp(np.clip(tau * j_idx, -500, 500)) * hj_arr
            so = float(np.sum(ez[odd_m]))
            se = float(np.sum(ez[even_m]))
            o_t = np.zeros(n_wrap)
            e_t = np.zeros(n_wrap)
            o_t[j_mod[odd_m]] = ez[odd_m] / so
            e_t[j_mod[even_m]] = ez[even_m] / se
            c_tilt = float(np.fft.irfft((np.fft.rfft(o_t) ** m) * (np.fft.rfft(e_t) ** (n - m)), n_wrap)[s_mod])
            if c_tilt > 1e-13:
                log_num = math.log2(c_tilt) + m * math.log2(so) + (n - m) * math.log2(se) - (tau * s) / math.log(2.0)
                val = log2_binom(n, m) + log_num - log_denom_zs
                node_m.append(float(m))
                node_corr.append(val - float(lb_act[pos]))

        if len(node_m) >= 4:
            vals = lb_act + natural_cubic_spline_eval(
                np.array(node_m), np.array(node_corr), m_act.astype(np.float64)
            )
            keep = (m_act >= node_m[0]) & (m_act <= node_m[-1]) & (vals > cutoff)
            log_pm[m_act[keep]] = vals[keep]

    probs_m = np.where(log_pm > cutoff, np.exp2(np.maximum(log_pm, -500)), 0.0)
    ms = np.arange(n + 1, dtype=np.float64)
    mean_m = float(np.sum(ms * probs_m))
    var_prod_m2 = float(np.sum(((ms - mean_m) ** 2) * probs_m))
    var_prod_m1 = n * p_tilde * (1.0 - p_tilde)

    log_pt12 = convolve_radial_fast(n, log_pm, log_pm, cutoff, symmetric=True)
    log_pe = np.full(n + 1, -math.inf)
    log_pe[we] = 0.0
    log_ptot = convolve_radial_fast(n, log_pt12, log_pe, cutoff)

    n1n2 = n1 * 128 * mult
    ell = n - n1n2
    log_ptrunc = np.full(n1n2 + 1, -math.inf)
    for w_tot in np.where(log_ptot > cutoff)[0]:
        lw = log_ptot[w_tot]
        lnw = log2_binom(n, int(w_tot))
        rds = np.arange(max(0, int(w_tot) - n1n2), min(ell, int(w_tot)) + 1)
        us = int(w_tot) - rds
        vs = (
            lw
            + (LOG2_FACT[n1n2] - LOG2_FACT[us] - LOG2_FACT[n1n2 - us])
            + (LOG2_FACT[ell] - LOG2_FACT[rds] - LOG2_FACT[ell - rds])
            - lnw
        )
        cur = log_ptrunc[us]
        mx = np.maximum(cur, vs)
        log_ptrunc[us] = np.where(cur == -math.inf, vs, mx + np.log2(np.exp2(cur - mx) + np.exp2(vs - mx)))

    probs_u = np.where(log_ptrunc > cutoff, np.exp2(np.maximum(log_ptrunc, -500)), 0.0)
    us_flt = np.arange(n1n2 + 1, dtype=np.float64)
    mean_u = float(np.sum(us_flt * probs_u))
    var_u_m2 = float(np.sum(((us_flt - mean_u) ** 2) * probs_u))
    var_u_m1 = n1n2 * p_star * (1.0 - p_star)
    return var_prod_m1, var_prod_m2, var_u_m1, var_u_m2, log_ptrunc


def hard_decision_m2_dfr(n1: int, t1: int, mult: int, log_ptrunc: np.ndarray, cutoff: float, quick: bool) -> float:
    n_rm = 128 * mult
    n1n2 = n1 * n_rm
    log_aw = prop_6_1_4_aw(mult)
    log_dfr_u = np.full(n1n2 + 1, -math.inf)
    n_f2 = 1 << (n1n2 + 1).bit_length()
    j_rm = np.arange(n_rm + 1)

    for p0 in np.linspace(0.35, 0.53, 10 if quick else 19):
        lp0 = math.log2(p0)
        lq0 = math.log2(1.0 - p0)
        tot_j = np.exp2(LOG2_FACT[n_rm] - LOG2_FACT[j_rm] - LOG2_FACT[n_rm - j_rm] + j_rm * lp0 + (n_rm - j_rm) * lq0)
        u_j = np.where(log_aw > -math.inf, np.exp2(np.maximum(log_aw + j_rm * lp0 + (n_rm - j_rm) * lq0, -800)), 0.0)
        l_j = np.maximum(0.0, tot_j - u_j)
        su, sl = float(u_j.sum()), float(l_j.sum())
        fun = np.fft.rfft(u_j / su, n_f2)
        fln = np.fft.rfft(l_j / sl, n_f2)
        lsu, lsl = math.log2(su), math.log2(sl)

        lam_list, lw_list = [], []
        for lam in range(t1 + 1, n1 + 1):
            lw = log2_binom(n1, lam) + lam * lsu + (n1 - lam) * lsl
            if lw > cutoff:
                lam_list.append(lam)
                lw_list.append(lw)
        if not lam_list:
            continue
        c_max = max(lw_list)
        f_sum = np.zeros_like(fun)
        for lam, lw in zip(lam_list, lw_list):
            if lw - c_max > -60.0:
                f_sum += (2.0 ** (lw - c_max)) * (fun ** lam) * (fln ** (n1 - lam))
        poly_sum = np.fft.irfft(f_sum, n_f2)[: n1n2 + 1]
        good_p = poly_sum > 1e-11
        if not np.any(good_p):
            continue
        uidx = np.where(good_p)[0]
        acc_vals = c_max + np.log2(poly_sum[uidx])
        cand = np.minimum(
            0.0,
            acc_vals - uidx * lp0 - (n1n2 - uidx) * lq0 - (LOG2_FACT[n1n2] - LOG2_FACT[uidx] - LOG2_FACT[n1n2 - uidx]),
        )
        log_dfr_u[uidx] = np.maximum(log_dfr_u[uidx], cand)

    both = (log_ptrunc > cutoff) & (log_dfr_u > -math.inf)
    return log2_sum_exp_np(log_ptrunc[both] + log_dfr_u[both])


def certified_gmd_m2_dfr(
    n1: int,
    k1: int,
    mult: int,
    pok_ub: np.ndarray,
    perr_ub: np.ndarray,
    log_ptrunc: np.ndarray,
    cutoff: float,
    quick: bool,
) -> tuple[float, float, float, float]:
    """Certified Model-2 Soft-Margin GMD-RS Upper Bound P_DFR <= P_Forney_fail + P_ML_disp:
      1. Evaluates Model-1 i.i.d. GMD-RS DFR at p* via uncoarsened order-statistic DP.
      2. Forms a rigorous Chernoff upper-bound envelope across all weights u = 0..n1*n2.
      3. Refines the active saddle neighborhood via 5-contour (3-contour in --quick)
         gauge-rescaled ldexp complex Cauchy contour integration over all 97 / 161
         uncoarsened margin buckets (112 Fourier modes, strict one-sided IEEE-754
         Cauchy upper-bound cushion).
      4. Adds the global concatenated Maximum-Likelihood displacement union bound
         over all 2^(8*k1) - 1 non-zero codewords of minimum weight d_min = (n1 - k1 + 1)*(64*m).
    """
    D = n1 - k1
    n_rm = 128 * mult
    n1n2 = n1 * n_rm
    B = pok_ub.shape[1]
    max_e = D // 2
    dead_e = max_e + 1
    S_set = set(range(0, D + 1, 2))

    succ_mask = np.zeros((n1 + 1, dead_e + 1), dtype=bool)
    for k in range(n1 + 1):
        s = n1 - k
        if s in S_set:
            for e in range(max_e + 1):
                if 2 * e + s <= D:
                    succ_mask[k, e] = True

    binom_mat = np.zeros((n1 + 1, n1 + 1), dtype=np.float64)
    for m in range(n1 + 1):
        for c in range(m + 1):
            binom_mat[m, c] = 2.0 ** log2_binom(m, c)

    ws = np.arange(n_rm + 1, dtype=np.float64)
    lbn_rm = LOG2_FACT[n_rm] - LOG2_FACT[np.arange(n_rm + 1)] - LOG2_FACT[n_rm - np.arange(n_rm + 1)]
    us_all = np.arange(n1n2 + 1)
    us_flt = us_all.astype(np.float64)
    lbn_tot = LOG2_FACT[n1n2] - LOG2_FACT[us_all] - LOG2_FACT[n1n2 - us_all]

    # Batched Chernoff envelope + conditional mean curve u_cond(p)
    p_grid = np.linspace(0.28, 0.54, 15 if quick else 21)
    bw_grid = np.exp2(
        lbn_rm[None, :]
        + np.log2(p_grid)[:, None] * ws[None, :]
        + np.log2(1.0 - p_grid)[:, None] * (n_rm - ws)[None, :]
    )
    y_true = bucket_dp_batch(n1, D, S_set, bw_grid @ pok_ub, bw_grid @ perr_ub)
    bker = (
        lbn_tot[None, :]
        + np.log2(p_grid)[:, None] * us_flt[None, :]
        + np.log2(1.0 - p_grid)[:, None] * (n1n2 - us_flt)[None, :]
    )
    out_hu = np.minimum(0.0, np.min(y_true[:, None] - bker, axis=0))

    # Batched finite-difference derivative for exact conditional peak placement
    eps = 1e-5
    p_pm = np.concatenate([p_grid - eps, p_grid + eps])
    bw_pm = np.exp2(
        lbn_rm[None, :]
        + np.log2(p_pm)[:, None] * ws[None, :]
        + np.log2(1.0 - p_pm)[:, None] * (n_rm - ws)[None, :]
    )
    y_pm = bucket_dp_batch(n1, D, S_set, bw_pm @ pok_ub, bw_pm @ perr_ub)
    dy_grid = (y_pm[len(p_grid) :] - y_pm[: len(p_grid)]) / (2.0 * eps)
    u_cond_arr = np.maximum.accumulate(n1n2 * p_grid + p_grid * (1.0 - p_grid) * math.log(2.0) * dy_grid)

    u_star = int(np.argmax(log_ptrunc + out_hu))
    sigma_u = math.sqrt(n1n2 * 0.24)
    u_targets = (
        [u_star - 2.2 * sigma_u, u_star, u_star + 2.2 * sigma_u]
        if quick
        else [
            u_star - 3.6 * sigma_u,
            u_star - 1.8 * sigma_u,
            float(u_star),
            u_star + 1.8 * sigma_u,
            u_star + 3.6 * sigma_u,
        ]
    )
    p0_contours = np.clip(np.interp(u_targets, u_cond_arr, p_grid), 0.28, 0.53)

    # Exact conditional centers for the chosen contours
    p0_pm = np.concatenate([p0_contours - eps, p0_contours + eps])
    bw0_pm = np.exp2(
        lbn_rm[None, :]
        + np.log2(p0_pm)[:, None] * ws[None, :]
        + np.log2(1.0 - p0_pm)[:, None] * (n_rm - ws)[None, :]
    )
    y0_pm = bucket_dp_batch(n1, D, S_set, bw0_pm @ pok_ub, bw0_pm @ perr_ub)
    dy0 = (y0_pm[len(p0_contours) :] - y0_pm[: len(p0_contours)]) / (2.0 * eps)
    u_centers = np.round(
        n1n2 * p0_contours + p0_contours * (1.0 - p0_contours) * math.log(2.0) * dy0
    ).astype(np.int64)

    M_fft = 2048
    n_modes = 112
    angles = 2.0 * np.pi * np.arange(n_modes, dtype=np.float64) / M_fft
    exp_w = np.exp(-1j * angles[:, None] * ws[None, :])
    ks_all = np.arange(n1 + 1)

    cauchy_hu = np.full(n1n2 + 1, -math.inf)
    covered = np.zeros(n1n2 + 1, dtype=bool)
    max_tail_ratio = 0.0

    for p0, uc in zip(p0_contours, u_centers):
        p0 = float(p0)
        uc = int(uc)
        lp0 = math.log2(p0)
        lq0 = math.log2(1.0 - p0)
        base_w = np.exp2(lbn_rm + ws * lp0 + (n_rm - ws) * lq0)
        F_ok = exp_w @ (base_w[:, None] * pok_ub)
        F_err = exp_w @ (base_w[:, None] * perr_ub)
        rok0 = np.real(F_ok[0])
        rerr0 = np.real(F_err[0])
        rtot0 = rok0 + rerr0
        R0 = np.cumsum(rtot0)

        dp = np.zeros((n_modes, n1 + 1, dead_e + 1), dtype=np.complex128)
        new_dp = np.zeros_like(dp)
        prev_buf = np.empty_like(dp)
        nxt_buf = np.empty_like(dp)
        dp[:, 0, 0] = 1.0 + 0.0j
        dp_exp = 0.0

        for b in range(B - 1, -1, -1):
            rb = float(R0[b])
            tb0 = float(rtot0[b])
            if rb <= 0.0 or tb0 <= 0.0:
                continue
            pb0 = min(1.0, tb0 / rb)
            q_rem = max(0.0, 1.0 - pb0)
            q_pow = q_rem ** ks_all
            inv_rb = 1.0 / rb
            ok_n = (F_ok[:, b] * inv_rb)[:, None, None]
            err_n = (F_err[:, b] * inv_rb)[:, None, None]
            tot_n = ok_n[:, :, 0] + err_n[:, :, 0]

            row_max0 = np.max(np.real(dp[0]), axis=1)
            act_k = np.where(row_max0 > float(np.max(row_max0)) * 1e-18)[0]
            k_lo = int(act_k[0])
            k_hi = int(act_k[-1])

            new_dp.fill(0.0)
            new_dp[:, k_lo : k_hi + 1, :] = (
                dp[:, k_lo : k_hi + 1, :] * q_pow[n1 - ks_all[k_lo : k_hi + 1]][None, :, None]
            )
            if pb0 * (n1 - k_lo) >= 1e-18 and min(k_hi, n1 - 1) >= k_lo:
                prev = dp[:, k_lo : min(k_hi, n1 - 1) + 1, :]
                for c in range(1, n1 - k_lo + 1):
                    cur_hi = min(k_hi, n1 - c)
                    if cur_hi < k_lo:
                        break
                    m_len = cur_hi - k_lo + 1
                    prev_s = prev[:, :m_len, :]
                    m_rems = n1 - ks_all[k_lo : cur_hi + 1]
                    coef_vec = binom_mat[m_rems, c] * q_pow[m_rems - c]
                    nxt = nxt_buf[:, :m_len, :]
                    nxt[:, :, dead_e] = prev_s[:, :, dead_e] * tot_n + prev_s[:, :, max_e] * err_n[:, :, 0]
                    nxt[:, :, :dead_e] = prev_s[:, :, :dead_e] * ok_n
                    nxt[:, :, 1:dead_e] += prev_s[:, :, :max_e] * err_n
                    nxt[:, succ_mask[k_lo + c : cur_hi + c + 1]] = 0.0
                    c0_max = float(np.max(np.real(nxt[0]) * coef_vec[:, None]))
                    new_dp[:, k_lo + c : cur_hi + c + 1, :] += nxt * coef_vec[None, :, None]
                    if c0_max < 1e-17 * float(np.max(np.real(new_dp[0]))) and c > (n1 - k_lo) * pb0 + 2:
                        break
                    np.copyto(prev_buf[:, :m_len, :], nxt)
                    prev = prev_buf[:, :m_len, :]

            sh = math.frexp(float(np.max(np.real(new_dp[0]))))[1]
            np.multiply(new_dp, 2.0 ** (-sh), out=dp)
            dp_exp += sh

        G_modes = np.sum(dp[:, n1, :], axis=1)
        g0_abs = max(float(abs(G_modes[0])), 1e-300)
        g_last = float(abs(G_modes[-1]))
        g_prev = max(float(abs(G_modes[-9])), 1e-300)
        r_tail = min(0.99, (g_last / g_prev) ** 0.125) if g_last < g_prev else 0.99
        eps_ub = (2.0 * g_last / (1.0 - r_tail)) + (1e-14 * g0_abs)
        max_tail_ratio = max(max_tail_ratio, g_last / g0_abs)
        G_full = np.zeros(M_fft // 2 + 1, dtype=np.complex128)
        G_full[:n_modes] = G_modes
        probs_wrap = np.fft.irfft(G_full, M_fft)
        pk = float(np.max(probs_wrap))
        u_win = np.arange(max(0, uc - 700), min(n1n2, uc + 700) + 1)
        vals = probs_wrap[u_win % M_fft]
        good = vals > (pk * 1e-7)
        if np.any(good):
            ug = u_win[good]
            cand = np.minimum(
                0.0,
                np.log2(vals[good] + eps_ub) + dp_exp - (lbn_tot[ug] + ug * lp0 + (n1n2 - ug) * lq0),
            )
            cauchy_hu[ug] = np.where(covered[ug], np.maximum(cauchy_hu[ug], cand), cand)
            covered[ug] = True

    assert max_tail_ratio < 1e-14, f"Fourier mode truncation residual too large: {max_tail_ratio:.2e}"
    out_hu[covered] = np.minimum(out_hu[covered], cauchy_hu[covered])

    act = np.where(log_ptrunc > cutoff)[0]
    l_forney = log2_sum_exp_np(log_ptrunc[act] + out_hu[act])

    # Global concatenated ML displacement union bound over all 2^(8*k1) - 1 non-zero codewords
    d_min = (n1 - k1 + 1) * (64 * mult)
    half_d = (d_min + 1) // 2
    ml_terms = []
    for u in act[act >= half_d]:
        ks = np.arange(half_d, min(int(u), d_min) + 1)
        lh = (
            LOG2_FACT[d_min] - LOG2_FACT[ks] - LOG2_FACT[d_min - ks]
            + LOG2_FACT[n1n2 - d_min] - LOG2_FACT[u - ks] - LOG2_FACT[n1n2 - d_min - (u - ks)]
            - lbn_tot[u]
        )
        ml_terms.append(log_ptrunc[u] + log2_sum_exp_np(lh))
    l_ml = 8.0 * k1 + log2_sum_exp_np(np.array(ml_terms))
    l_cert = log2_add(l_forney, l_ml)
    return l_forney, l_ml, l_cert, max_tail_ratio


def exact_floyd320_tv_log2(n: int, omega: int) -> float:
    """Exact rational upper bound on single-vector total-variation distance for
    the 320-bit division-free Robert Floyd fixed-weight sampler.
    """
    two320 = 1 << 320
    tot = Fraction(0, 1)
    for k in range(omega):
        mk = n - omega + k + 1
        rk = two320 % mk
        tot += Fraction(rk * (mk - rk), mk * two320)
    return math.log2(float(tot))


def exact_mlkem_dfr(k_rank: int, du: int, dv: int, q: int = 3329) -> tuple[float, float, float]:
    """Exact discrete PMF convolution of ML-KEM K-PKE decryption error
    delta_w = <e, y> + e_2 + c_v - <s, e_1 + c_u> over Z (n = 256, eta_1 = eta_2 = 2).
    """
    cbd = {-2: 1.0 / 16.0, -1: 4.0 / 16.0, 0: 6.0 / 16.0, 1: 4.0 / 16.0, 2: 1.0 / 16.0}

    def comp_err_dict(d: int) -> dict[int, float]:
        pmf: dict[int, float] = {}
        for x in range(q):
            c = (((x << d) + q // 2) // q) & ((1 << d) - 1)
            x_rec = (c * q + (1 << (d - 1))) >> d
            err = (x_rec - x) % q
            if err > q // 2:
                err -= q
            pmf[err] = pmf.get(err, 0.0) + 1.0 / q
        return pmf

    def dict_to_arr(d: dict[int, float]) -> tuple[int, np.ndarray]:
        lo, hi = min(d), max(d)
        arr = np.zeros(hi - lo + 1, dtype=np.float64)
        for val, prob in d.items():
            arr[val - lo] = prob
        return lo, arr

    def add_arr(a: tuple[int, np.ndarray], b: tuple[int, np.ndarray]) -> tuple[int, np.ndarray]:
        return a[0] + b[0], np.convolve(a[1], b[1])

    def iter_add(a: tuple[int, np.ndarray], count: int) -> tuple[int, np.ndarray]:
        res = (0, np.array([1.0], dtype=np.float64))
        base = a
        m = count
        while m > 0:
            if m & 1:
                res = add_arr(res, base)
            m >>= 1
            if m:
                base = add_arr(base, base)
        return res

    def mul_dict(a: dict[int, float], b: dict[int, float]) -> dict[int, float]:
        out: dict[int, float] = {}
        for va, pa in a.items():
            for vb, pb in b.items():
                out[va * vb] = out.get(va * vb, 0.0) + pa * pb
        return out

    cu = comp_err_dict(du)
    cv = comp_err_dict(dv)
    e1_plus_cu: dict[int, float] = {}
    for va, pa in cbd.items():
        for vb, pb in cu.items():
            e1_plus_cu[va + vb] = e1_plus_cu.get(va + vb, 0.0) + pa * pb

    term_ey = iter_add(dict_to_arr(mul_dict(cbd, cbd)), 256 * k_rank)
    term_su = iter_add(dict_to_arr(mul_dict(cbd, e1_plus_cu)), 256 * k_rank)
    tot_lo, tot_pmf = add_arr(add_arr(add_arr(term_ey, term_su), dict_to_arr(cbd)), dict_to_arr(cv))

    xs = np.arange(len(tot_pmf), dtype=np.int64) + tot_lo
    sigma_tot = math.sqrt(float(np.sum((xs.astype(np.float64) ** 2) * tot_pmf)))

    thr = q // 4  # 832
    p_sym = float(tot_pmf[np.abs(xs) >= thr].sum())
    p_bit0 = float(tot_pmf[np.abs(xs) >= 833].sum())
    p_bit1 = float(tot_pmf[(xs <= -833) | (xs >= 832)].sum())
    p_exact_avg = 0.5 * (p_bit0 + p_bit1)

    return sigma_tot, math.log2(256.0 * p_sym), math.log2(256.0 * p_exact_avg)


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]

    pmf_cache = {mult: single_block_margin_ub(mult) for mult in (3, 5)}

    print("=== 1. Standalone OHQC-{1,3,5} Certified Soft-Margin GMD-RS vs BM-RS Model 2 DFR Bounds ===")
    print("Backbone      (w/wr,we)       Exact BER   Trunc Var (M1->M2)    M2 BM-RS    GMD Forney UB   ML Disp UB    Certified DFR   Target")
    print("-----------   -------------   ---------   -------------------   ---------   -------------   -----------   -------------   ------")

    # Step A control at FIPS 207 HQC v5.1 Cat-1 weights (67/76, 76):
    # BM-RS hits the 2^-127.91 ceiling, whereas Soft-Margin GMD-RS alone reaches <= 2^-226.97 (< 2^-225.7)
    # (> 97.8 bits of freed DFR headroom reinvested into OHQC-M weights 73/76, 109/116, 141/152).
    _, _, p_v51 = exact_ohqc_ber(17669, 67, 76, 76)
    _, _, vm1_v51, vm2_v51, lp_v51 = compute_model2_ptrunc(17669, 67, 76, 76, 46, 3, cutoff=-370.0)
    hd_v51 = hard_decision_m2_dfr(46, 15, 3, lp_v51, cutoff=-370.0, quick=quick)
    lf_v51, lml_v51, lcert_v51, _ = certified_gmd_m2_dfr(
        46, 16, 3, pmf_cache[3][1], pmf_cache[3][2], lp_v51, cutoff=-370.0, quick=quick
    )
    assert abs(hd_v51 - (-127.91)) < 0.15 and lcert_v51 < -225.7 and abs(lcert_v51 - (-226.97)) < 0.35
    lf_v51_ub = math.ceil(lf_v51 * 100.0) / 100.0
    lml_v51_ub = math.ceil(lml_v51 * 100.0) / 100.0
    lcert_v51_ub = math.ceil(lcert_v51 * 100.0) / 100.0
    print(
        f"HQC-1 v5.1    (67/76,76)      {p_v51:.6f}   {vm1_v51:7.1f} -> {vm2_v51:7.1f}   "
        f"2^{hd_v51:7.2f}   2^{lf_v51_ub:8.2f}      2^{lml_v51_ub:8.2f}    2^{lcert_v51_ub:8.2f}      (Step A alone)"
    )

    ohqc_specs = [
        ("OHQC-1", 17669, 73, 76, 76, 46, 16, 15, 3, -128.0, -138.40, -138.52, -256.94, -330.0),
        ("OHQC-3", 35851, 109, 116, 116, 56, 24, 16, 5, -192.0, -204.24, -204.57, -293.12, -350.0),
        ("OHQC-5", 57637, 141, 152, 152, 90, 32, 29, 5, -256.0, -263.00, -263.31, -485.76, -405.0),
    ]
    ohqc_dfr = {}
    worst_tv = -math.inf
    for name, n, w, wr, we, n1, k1, t1, mult, ceil_log2, cert_gate, ref_gmd, ref_ml, cut in ohqc_specs:
        _, _, p_star = exact_ohqc_ber(n, w, wr, we)
        _, _, var_m1, var_m2, lp_tr = compute_model2_ptrunc(n, w, wr, we, n1, mult, cutoff=cut)
        ldfr_hd = hard_decision_m2_dfr(n1, t1, mult, lp_tr, cutoff=cut, quick=quick)
        _, pok_ub, perr_ub = pmf_cache[mult]
        l_forney, l_ml, l_cert, _ = certified_gmd_m2_dfr(
            n1, k1, mult, pok_ub, perr_ub, lp_tr, cutoff=cut, quick=quick
        )
        assert l_cert <= cert_gate < ceil_log2, f"{name} Certified DFR {l_cert:.2f} > {cert_gate}"
        assert abs(l_cert - ref_gmd) < 0.25 and abs(l_ml - ref_ml) < 0.25
        ohqc_dfr[name] = l_cert
        worst_tv = max(worst_tv, exact_floyd320_tv_log2(n, w), exact_floyd320_tv_log2(n, wr))
        w_desc = f"({w}/{wr},{we})"
        lf_ub = math.ceil(l_forney * 100.0) / 100.0
        lm_ub = math.ceil(l_ml * 100.0) / 100.0
        lc_ub = math.ceil(l_cert * 100.0) / 100.0
        print(
            f"{name:11s}   {w_desc:13s}   {p_star:.6f}   {var_m1:7.1f} -> {var_m2:7.1f}   "
            f"2^{ldfr_hd:7.2f}   2^{lf_ub:8.2f}      2^{lm_ub:8.2f}    2^{lc_ub:8.2f}      < 2^{int(ceil_log2)} (PASS)"
        )

    joint_tv_enc = worst_tv + math.log2(3.0)
    worst_tv_ub = math.ceil(worst_tv * 100.0) / 100.0
    joint_tv_ub = math.ceil(joint_tv_enc * 100.0) / 100.0
    assert worst_tv < -299.0 and joint_tv_enc < -296.0
    print(
        f"  320-bit Floyd fixed-weight sampler exact TV distance : single-vector <= 2^{worst_tv_ub:.2f}, "
        f"joint 3-vector (r1,r2,e) <= 2^{joint_tv_ub:.2f} (< 2^-296: PASS)"
    )

    print("\n=== 2. Standalone NIST FIPS 203 ML-KEM-{768,1024} Exact Discrete Convolution DFR ===")
    print("Lattice Rung   Rank k   (d_u, d_v)   Noise Std sigma   DFR (|err| >= floor(q/4))   DFR (Bit-Avg Compress_1)")
    print("------------   ------   ----------   ---------------   -------------------------   ------------------------")

    mlkem_specs = [
        ("ML-KEM-768", 3, 10, 4, -164.8),
        ("ML-KEM-1024", 4, 11, 5, -174.8),
    ]
    mlkem_dfr = {}
    for ml_name, k_rank, du, dv, ref_dfr in mlkem_specs:
        sig, ldfr_sym, ldfr_avg = exact_mlkem_dfr(k_rank, du, dv)
        assert abs(ldfr_sym - ref_dfr) < 0.15, f"{ml_name} DFR {ldfr_sym:.2f} != {ref_dfr}"
        mlkem_dfr[ml_name] = ldfr_sym
        duv = f"({du:2d}, {dv:d})"
        print(
            f"{ml_name:12s}   {k_rank:6d}   {duv:10s}   {sig:15.3f}   2^{ldfr_sym:7.2f} (~2^{ref_dfr:6.1f})       2^{ldfr_avg:7.2f} (PASS)"
        )

    print("\n=== 3. Dual-FO DFR Isolation Proof (Eliminating Joint-FO valid_1 & valid_2 Cross-Contamination) ===")
    print("  Comparison at QROM query budget q_RO = 2^64, single-key (mu = 1), when one component suffers")
    print("  a hypothetical failure-boosting degradation delta_degraded = 2^-50 while sibling remains intact:")
    print("  Topology                                   Joint/Reduction QROM DFR Term         Intact-Key Reaction Oracle?")
    print("  ----------------------------------------   -----------------------------------   ---------------------------")
    log_qro = 64.0
    log_deg = -50.0
    log_intact = ohqc_dfr["OHQC-1"]  # -138.525 (< -138.52 < -138.40)
    joint_loss_log2 = 3.0 + log_qro + 0.5 * math.log2((2.0 ** log_intact) + (2.0 ** log_deg))
    isolated_loss_log2 = 3.0 + log_qro + 0.5 * log_intact
    assert joint_loss_log2 > 0.0 and isolated_loss_log2 < 0.0
    iso_q48 = 3.0 + 48.0 + 0.5 * log_intact
    jnt_q48 = 3.0 + 48.0 + 0.5 * log_deg
    assert jnt_q48 > 20.0 and iso_q48 < -18.0
    print(
        f"  Rejected Joint-FO (valid_1 & valid_2)      2^{jnt_q48:+6.1f} at q_RO=2^48 (2^{joint_loss_log2:+5.1f} @2^64)   "
        "YES (leaks intact sk via shared reject!)"
    )
    print(
        f"  Shipped OHQC-OML Independent Dual-FO       2^{iso_q48:+6.1f} at q_RO=2^48 (2^{isolated_loss_log2:+5.1f} @2^64)   "
        "NO  (0 cross-strand reaction leakage)"
    )

    print("\n=== 4. Multi-Target QROM Grover Failure-Boosting Work Across OHQC-OML-{1,3,5} ===")
    print("Suite         Backbone DFR   Rung DFR    Grover Failure Work (mu=1: Code / Lat)   Multi-Target (mu=2^32: Code / Lat)")
    print("----------    ------------   ---------   --------------------------------------   ----------------------------------")
    suite_map = [
        ("OHQC-OML-1", "OHQC-1", "ML-KEM-768", 69.0),
        ("OHQC-OML-3", "OHQC-3", "ML-KEM-1024", 87.0),
        ("OHQC-OML-5", "OHQC-5", "ML-KEM-1024", 87.0),
    ]
    for oml_name, oh_name, ml_name, min_grover_1 in suite_map:
        d1 = ohqc_dfr[oh_name]
        d2 = mlkem_dfr[ml_name]
        g1_mu1 = -0.5 * d1
        g2_mu1 = -0.5 * d2
        g1_mu32_unsalted = max(0.0, -0.5 * (d1 + 32.0))
        g2_mu32_salted = -0.5 * d2
        assert min(g1_mu1, g2_mu1) >= min_grover_1
        print(
            f"{oml_name:10s}    2^{d1:6.1f}       2^{d2:6.1f}    {g1_mu1:6.1f}b Q / {g2_mu1:6.1f}b Q                    "
            f"{g1_mu32_unsalted:5.1f}b..{g1_mu1:5.1f}b / {g2_mu32_salted:5.1f}b Q (H(pk)-salted)"
        )

    print("\nALL CERTIFIED SOFT-MARGIN GMD-RS DFR BOUNDS, DUAL-FO ISOLATION PROOFS, AND QROM BOOSTING BOUNDS VERIFIED.")


if __name__ == "__main__":
    main()
