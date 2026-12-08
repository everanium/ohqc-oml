#!/usr/bin/env python3
"""Empirical Statistical Balance, Non-Affinity, Strict Avalanche Criterion (SAC),
and Cross-Suite Domain Isolation Verification of Origami-512 + OrigamiDerive
Ciphertext Cloaking in OHQC-OML-{1,3,5}.

Evaluates and verifies:
  1. Cloaking keystream bit balance (ones ratio ~0.5000), 256-bin byte chi-square
     goodness-of-fit, adjacent 32-byte block decorrelation, first-order non-affinity
     f(a) ^ f(b) ^ f(c) ^ f(a ^ b ^ c) (~50.0% weight, proving non-linearity across
     ss_1, pkDigest, and h_1), and length-prefixed transcript framing separation
     across 1088-byte (OHQC-OML-1) and 1568-byte (OHQC-OML-3/5) cloak masks.
  2. Strict Avalanche Criterion (SAC) across full 1088-byte (8,704-bit) and
     1568-byte (12,544-bit) ct_2_cloaked ciphertexts under 1-bit perturbations in
     ss_1, pkDigest, h_1 (direct and via ct_1), and paramID, plus 256-bit
     OHQC-OML-v1-COMB shared-secret SAC across ss_1, ss_2, pkDigest, h_1, h_2,
     and paramID.
  3. Mutual cross-suite domain isolation across paramID in {1, 3, 5} (pairs (1, 3),
     (1, 5), and (3, 5), including OHQC-OML-3 vs OHQC-OML-5 which share 1568-byte
     ML-KEM-1024 ciphertexts) and cross-stage domain-tag separation.

Usage:
    python3 analysis/cloak_avalanche.py [--quick]
"""

import hashlib
import random
import struct
import sys

MASK64 = 0xFFFFFFFFFFFFFFFF
MASK32 = 0xFFFFFFFF
ROUNDS = 16
LANE_ROT = [0, 11, 23, 37, 7, 19, 31, 43]
ARX_ROT0 = [13, 29, 41, 53]
ARX_ROT1 = [17, 31, 47, 59]
ARX_ROT2 = [19, 37, 43, 61]


def shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def rotl64(x: int, r: int) -> int:
    r &= 63
    return (x & MASK64) if r == 0 else (((x << r) | ((x & MASK64) >> (64 - r))) & MASK64)


_BREV16 = [0] * 65536
for _v in range(65536):
    _x = _v
    _x = ((_x & 0x5555) << 1) | ((_x >> 1) & 0x5555)
    _x = ((_x & 0x3333) << 2) | ((_x >> 2) & 0x3333)
    _x = ((_x & 0x0F0F) << 4) | ((_x >> 4) & 0x0F0F)
    _BREV16[_v] = ((_x & 0x00FF) << 8) | ((_x >> 8) & 0x00FF)


def bitrev64(x: int) -> int:
    b16 = _BREV16
    return (
        (b16[x & 0xFFFF] << 48)
        | (b16[(x >> 16) & 0xFFFF] << 32)
        | (b16[(x >> 32) & 0xFFFF] << 16)
        | b16[(x >> 48) & 0xFFFF]
    )


def _build_origami_constants():
    buf = shake256(b"OHQC-ORIGAMI-CONSTANTS-V1", (ROUNDS * 8 * 3 + ROUNDS) * 8)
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


def origami_permute512(st: list[int]) -> None:
    b16 = _BREV16
    rc = ROUND_CONST
    tc = TSTEP_CONST
    t1 = TAU_1D
    tp_arr = TAU_PAIR
    m64 = MASK64
    for r in range(ROUNDS):
        base = r * 8
        for i in range(8):
            x = (st[i] ^ rc[base + i]) & m64
            x = (x + (((x * x) & m64) | tc[base + i])) & m64
            x = (
                (b16[x & 0xFFFF] << 48)
                | (b16[(x >> 16) & 0xFFFF] << 32)
                | (b16[(x >> 32) & 0xFFFF] << 16)
                | b16[(x >> 48) & 0xFFFF]
            )
            rot = LANE_ROT[i]
            if rot:
                x = ((x << rot) | (x >> (64 - rot))) & m64
            tau = t1[base + i]
            st[i] = ((tau - 1 - x) & m64) if x < tau else x
        tp = tp_arr[r]
        if ((st[0] + st[1]) & m64) < tp:
            st[0], st[1] = st[1], st[0]
        if ((st[2] + st[3]) & m64) < tp:
            st[2], st[3] = st[3], st[2]
        if ((st[4] + st[5]) & m64) < tp:
            st[4], st[5] = st[5], st[4]
        if ((st[6] + st[7]) & m64) < tp:
            st[6], st[7] = st[7], st[6]

        st[0] = (st[0] + st[1]) & m64
        st[1] = (((st[1] << 13) | (st[1] >> 51)) & m64) ^ st[0]
        st[2] = (st[2] + st[3]) & m64
        st[3] = (((st[3] << 29) | (st[3] >> 35)) & m64) ^ st[2]
        st[4] = (st[4] + st[5]) & m64
        st[5] = (((st[5] << 41) | (st[5] >> 23)) & m64) ^ st[4]
        st[6] = (st[6] + st[7]) & m64
        st[7] = (((st[7] << 53) | (st[7] >> 11)) & m64) ^ st[6]

        st[0] = (st[0] + st[2]) & m64
        st[2] = (((st[2] << 17) | (st[2] >> 47)) & m64) ^ st[0]
        st[1] = (st[1] + st[3]) & m64
        st[3] = (((st[3] << 31) | (st[3] >> 33)) & m64) ^ st[1]
        st[4] = (st[4] + st[6]) & m64
        st[6] = (((st[6] << 47) | (st[6] >> 17)) & m64) ^ st[4]
        st[5] = (st[5] + st[7]) & m64
        st[7] = (((st[7] << 59) | (st[7] >> 5)) & m64) ^ st[5]

        st[0] = (st[0] + st[4]) & m64
        st[4] = (((st[4] << 19) | (st[4] >> 45)) & m64) ^ st[0]
        st[1] = (st[1] + st[5]) & m64
        st[5] = (((st[5] << 37) | (st[5] >> 27)) & m64) ^ st[1]
        st[2] = (st[2] + st[6]) & m64
        st[6] = (((st[6] << 43) | (st[6] >> 21)) & m64) ^ st[2]
        st[3] = (st[3] + st[7]) & m64
        st[7] = (((st[7] << 61) | (st[7] >> 3)) & m64) ^ st[3]


def origami_derive(domain_tag: bytes, seed: bytes, context: bytes, out_bytes: int) -> bytes:
    transcript = (
        bytes([len(domain_tag)])
        + domain_tag
        + struct.pack("<I", len(seed))
        + seed
        + struct.pack("<I", len(context))
        + context
    )
    shake_stream = bytearray(shake256(b"OHQC-v1-SHAKE" + transcript, out_bytes))

    st = [
        0x4F4851432D4F5249,
        0x47414D492D535452,
        len(domain_tag),
        len(seed) ^ ((len(context) & MASK32) << 32),
        0x243F6A8885A308D3,
        0x13198A2E03707344,
        0xA4093822299F31D0,
        0x082EFA98EC4E6C89,
    ]
    origami_permute512(st)

    full_blocks = len(transcript) // 32
    for b in range(full_blocks):
        p = b * 32
        for w in range(4):
            st[w] ^= struct.unpack_from("<Q", transcript, p + w * 8)[0]
        origami_permute512(st)

    rem = len(transcript) - full_blocks * 32
    tail = bytearray(32)
    if rem > 0:
        tail[:rem] = transcript[full_blocks * 32 :]
    tail[rem] = 0x80
    for w in range(4):
        st[w] ^= struct.unpack_from("<Q", tail, w * 8)[0]
    st[4] ^= 0x8000000000000001 ^ out_bytes
    origami_permute512(st)

    num_blocks = (out_bytes + 31) // 32
    for ctr in range(num_blocks):
        blk = list(st)
        blk[4] ^= ctr
        blk[5] ^= bitrev64(ctr)
        origami_permute512(blk)
        blk_bytes = struct.pack("<4Q", blk[0], blk[1], blk[2], blk[3])
        dst_off = ctr * 32
        take = min(32, out_bytes - dst_off)
        for i in range(take):
            shake_stream[dst_off + i] ^= blk_bytes[i]

    return bytes(shake_stream)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def hamming_ratio(a: bytes, b: bytes) -> float:
    tot_bits = 8 * len(a)
    flips = sum((x ^ y).bit_count() for x, y in zip(a, b))
    return flips / float(tot_bits)


def cloak_ct2(param_id: int, ct2: bytes, ss1: bytes, pk_digest: bytes, h1: bytes) -> bytes:
    mask = origami_derive(b"OHQC-OML-v1-CLOAK", ss1, bytes([param_id]) + pk_digest + h1, len(ct2))
    return xor_bytes(ct2, mask)


def derive_comb_ss(param_id: int, ss1: bytes, ss2: bytes, pk_digest: bytes, h1: bytes, h2: bytes) -> bytes:
    return origami_derive(
        b"OHQC-OML-v1-COMB",
        ss1 + ss2,
        bytes([param_id]) + pk_digest + h1 + h2,
        32,
    )


def check_balance_chi2_and_nonaffinity(rng: random.Random, quick: bool) -> None:
    print("=== 1. Origami-512 + OrigamiDerive Cloaking Keystream Balance, Chi-Square & Non-Affinity ===")
    n_samples = 2 if quick else 32

    print("Suite        OutLen (B)   Samples   Bit Ones Ratio   Byte Chi^2 (df=255)   Adj-Block HD   Non-Affinity HW")
    print("----------   ----------   -------   --------------   -------------------   ------------   ---------------")

    for suite, pid, out_len in [("OHQC-OML-1", 1, 1088), ("OHQC-OML-3", 3, 1568), ("OHQC-OML-5", 5, 1568)]:
        ones = 0
        tot_bits = 0
        hist = [0] * 256
        adj_hd_sum = 0.0
        adj_pairs = 0
        nonaff_sum = 0.0

        for _ in range(n_samples):
            ss1_a = rng.randbytes(32)
            pkd = rng.randbytes(32)
            h1 = rng.randbytes(32)
            ctx = bytes([pid]) + pkd + h1
            mask_a = origami_derive(b"OHQC-OML-v1-CLOAK", ss1_a, ctx, out_len)

            for byte_val in mask_a:
                ones += byte_val.bit_count()
                hist[byte_val] += 1
            tot_bits += 8 * out_len

            n_blks = out_len // 32
            for b in range(n_blks - 1):
                adj_hd_sum += hamming_ratio(mask_a[b * 32 : (b + 1) * 32], mask_a[(b + 1) * 32 : (b + 2) * 32])
                adj_pairs += 1

            # First-order non-affinity check: f(a) ^ f(b) ^ f(c) ^ f(a ^ b ^ c) must have ~50% weight (not 0)
            ss1_b = rng.randbytes(32)
            ss1_c = rng.randbytes(32)
            ss1_abc = xor_bytes(xor_bytes(ss1_a, ss1_b), ss1_c)
            mask_b = origami_derive(b"OHQC-OML-v1-CLOAK", ss1_b, ctx, out_len)
            mask_c = origami_derive(b"OHQC-OML-v1-CLOAK", ss1_c, ctx, out_len)
            mask_abc = origami_derive(b"OHQC-OML-v1-CLOAK", ss1_abc, ctx, out_len)
            quad = xor_bytes(xor_bytes(mask_a, mask_b), xor_bytes(mask_c, mask_abc))
            nonaff_sum += sum(x.bit_count() for x in quad) / float(8 * out_len)

        ones_ratio = ones / float(tot_bits)
        exp_bin = (n_samples * out_len) / 256.0
        chi2 = sum(((c - exp_bin) ** 2) / exp_bin for c in hist)
        adj_hd = adj_hd_sum / adj_pairs
        nonaff_hw = nonaff_sum / n_samples

        assert 0.485 <= ones_ratio <= 0.515
        assert 120.0 <= chi2 <= 420.0
        assert 0.475 <= adj_hd <= 0.525
        assert 0.475 <= nonaff_hw <= 0.525

        print(
            f"{suite:10s}   {out_len:10d}   {n_samples:7d}   {ones_ratio:14.5f}   {chi2:19.2f}   "
            f"{adj_hd * 100:10.2f}%    {nonaff_hw * 100:13.2f}%"
        )

    # Length-prefixed transcript boundary shift check (seed || ctx concatenation ambiguity test)
    n_frame = 32 if quick else 128
    distinct_frame = 0
    for _ in range(n_frame):
        blob = rng.randbytes(97)
        out_split_32 = origami_derive(b"OHQC-OML-v1-CLOAK", blob[:32], blob[32:], 64)
        out_split_48 = origami_derive(b"OHQC-OML-v1-CLOAK", blob[:48], blob[48:], 64)
        out_tag_shift = origami_derive(b"OHQC-OML-v1-CLOA", b"K" + blob[:31], blob[31:], 64)
        if out_split_32 != out_split_48 and out_split_32 != out_tag_shift and out_split_48 != out_tag_shift:
            distinct_frame += 1
    assert distinct_frame == n_frame
    print(f"  Transcript length-prefix framing collision resistance : {distinct_frame} / {n_frame} boundary shifts distinct")


def check_cloak_and_comb_sac(rng: random.Random, quick: bool) -> None:
    print("\n=== 2. Strict Avalanche Criterion (SAC) Across 1088 B & 1568 B ct_2_cloaked and 32 B COMB ss ===")
    n_trials = 1 if quick else 8
    bit_stride = 64 if quick else 8

    print("Target Surface               Input Perturbed   Flips Tested   Mean Flip Ratio   [Min Flip, Max Flip]")
    print("--------------------------   ---------------   ------------   ---------------   --------------------")

    for label, pid, ct2_len in [("OHQC-OML-1 ct_2 (1088 B)", 1, 1088), ("OHQC-OML-3/5 ct_2 (1568 B)", 3, 1568)]:
        for field_name in ("ss_1 (256b)", "pkDigest (256b)", "h_1 (256b)", "ct_1 -> h_1", "paramID (8b)"):
            ratios = []
            for _ in range(n_trials):
                ct2 = rng.randbytes(ct2_len)
                ss1 = bytearray(rng.randbytes(32))
                pkd = bytearray(rng.randbytes(32))
                ct1 = bytearray(rng.randbytes(512))
                h1 = bytearray(shake256(b"OHQC-OML-v1-CT1" + bytes([pid]) + bytes(ct1), 32))
                base_c = cloak_ct2(pid, ct2, bytes(ss1), bytes(pkd), bytes(h1))

                if field_name == "paramID (8b)":
                    for b in range(8):
                        c_pert = cloak_ct2(pid ^ (1 << b), ct2, bytes(ss1), bytes(pkd), bytes(h1))
                        ratios.append(hamming_ratio(base_c, c_pert))
                elif field_name == "ct_1 -> h_1":
                    for b in range(0, 256, bit_stride):
                        ct1_p = bytearray(ct1)
                        ct1_p[b >> 3] ^= 1 << (b & 7)
                        h1_p = shake256(b"OHQC-OML-v1-CT1" + bytes([pid]) + bytes(ct1_p), 32)
                        c_pert = cloak_ct2(pid, ct2, bytes(ss1), bytes(pkd), h1_p)
                        ratios.append(hamming_ratio(base_c, c_pert))
                else:
                    for b in range(0, 256, bit_stride):
                        ss1_p = bytearray(ss1)
                        pkd_p = bytearray(pkd)
                        h1_p = bytearray(h1)
                        if field_name.startswith("ss_1"):
                            ss1_p[b >> 3] ^= 1 << (b & 7)
                        elif field_name.startswith("pkDigest"):
                            pkd_p[b >> 3] ^= 1 << (b & 7)
                        else:
                            h1_p[b >> 3] ^= 1 << (b & 7)
                        c_pert = cloak_ct2(pid, ct2, bytes(ss1_p), bytes(pkd_p), bytes(h1_p))
                        ratios.append(hamming_ratio(base_c, c_pert))

            mean_r = sum(ratios) / len(ratios)
            min_r, max_r = min(ratios), max(ratios)
            assert 0.49 <= mean_r <= 0.51 and 0.46 <= min_r and max_r <= 0.54
            print(
                f"{label:26s}   {field_name:15s}   {len(ratios):12d}   {mean_r * 100:13.3f}%    "
                f"[{min_r * 100:6.2f}%, {max_r * 100:6.2f}%]"
            )

    # Verify OHQC-OML-v1-COMB 32-byte shared-secret SAC across all 6 inputs
    comb_stride = 8
    comb_trials = 3 if quick else (n_trials * 2)
    for comb_field in ("ss_1", "ss_2", "pkDigest", "h_1", "h_2", "paramID"):
        ratios = []
        for t in range(comb_trials):
            pid = (1, 3, 5)[t % 3]
            ss1 = bytearray(rng.randbytes(32))
            ss2 = bytearray(rng.randbytes(32))
            pkd = bytearray(rng.randbytes(32))
            h1 = bytearray(rng.randbytes(32))
            h2 = bytearray(rng.randbytes(32))
            base_ss = derive_comb_ss(pid, bytes(ss1), bytes(ss2), bytes(pkd), bytes(h1), bytes(h2))

            if comb_field == "paramID":
                for b in range(8):
                    p_ss = derive_comb_ss(pid ^ (1 << b), bytes(ss1), bytes(ss2), bytes(pkd), bytes(h1), bytes(h2))
                    ratios.append(hamming_ratio(base_ss, p_ss))
            else:
                for b in range(0, 256, comb_stride):
                    m_map = {"ss_1": bytearray(ss1), "ss_2": bytearray(ss2), "pkDigest": bytearray(pkd), "h_1": bytearray(h1), "h_2": bytearray(h2)}
                    m_map[comb_field][b >> 3] ^= 1 << (b & 7)
                    p_ss = derive_comb_ss(
                        pid,
                        bytes(m_map["ss_1"]),
                        bytes(m_map["ss_2"]),
                        bytes(m_map["pkDigest"]),
                        bytes(m_map["h_1"]),
                        bytes(m_map["h_2"]),
                    )
                    ratios.append(hamming_ratio(base_ss, p_ss))
        mean_r = sum(ratios) / len(ratios)
        assert 0.48 <= mean_r <= 0.52
        print(
            f"{'OHQC-OML COMB ss (32 B)':26s}   {comb_field:15s}   {len(ratios):12d}   {mean_r * 100:13.3f}%    "
            f"[{min(ratios) * 100:6.2f}%, {max(ratios) * 100:6.2f}%]"
        )


def check_cross_suite_isolation(rng: random.Random, quick: bool) -> None:
    print("\n=== 3. Mutual Cross-Suite (paramID in {1, 3, 5}) & Cross-Stage Domain Isolation ===")
    n_iso = 4 if quick else 32

    print("Suite Pair                  pkDigest HD   h_1 HD    mask_2 HD (1088B)   h_2 HD    Final ss HD   Collisions")
    print("-------------------------   -----------   -------   -----------------   -------   -----------   ----------")

    for pid_a, pid_b, desc in [
        (1, 3, "OHQC-OML-1 vs OHQC-OML-3"),
        (1, 5, "OHQC-OML-1 vs OHQC-OML-5"),
        (3, 5, "OHQC-OML-3 vs OHQC-OML-5"),
    ]:
        pkd_hd = h1_hd = m2_hd = h2_hd = ss_hd = 0.0
        collisions = 0
        for _ in range(n_iso):
            pk_blob = rng.randbytes(4096)
            ct1_blob = rng.randbytes(4433)
            ct2_blob = rng.randbytes(1568)
            ss1 = rng.randbytes(32)
            ss2 = rng.randbytes(32)

            pkd_a = shake256(b"OHQC-OML-v1-PK" + bytes([pid_a]) + pk_blob, 32)
            pkd_b = shake256(b"OHQC-OML-v1-PK" + bytes([pid_b]) + pk_blob, 32)
            h1_a = shake256(b"OHQC-OML-v1-CT1" + bytes([pid_a]) + ct1_blob, 32)
            h1_b = shake256(b"OHQC-OML-v1-CT1" + bytes([pid_b]) + ct1_blob, 32)

            len_a = 1088 if pid_a == 1 else 1568
            len_b = 1088 if pid_b == 1 else 1568
            c2_a = cloak_ct2(pid_a, ct2_blob[:len_a], ss1, pkd_a, h1_a)
            c2_b = cloak_ct2(pid_b, ct2_blob[:len_b], ss1, pkd_b, h1_b)

            h2_a = shake256(b"OHQC-OML-v1-CT2" + bytes([pid_a]) + c2_a, 32)
            h2_b = shake256(b"OHQC-OML-v1-CT2" + bytes([pid_b]) + c2_b, 32)
            ss_a = derive_comb_ss(pid_a, ss1, ss2, pkd_a, h1_a, h2_a)
            ss_b = derive_comb_ss(pid_b, ss1, ss2, pkd_b, h1_b, h2_b)

            if pkd_a == pkd_b or h1_a == h1_b or c2_a[:1088] == c2_b[:1088] or h2_a == h2_b or ss_a == ss_b:
                collisions += 1

            pkd_hd += hamming_ratio(pkd_a, pkd_b)
            h1_hd += hamming_ratio(h1_a, h1_b)
            m2_hd += hamming_ratio(c2_a[:1088], c2_b[:1088])
            h2_hd += hamming_ratio(h2_a, h2_b)
            ss_hd += hamming_ratio(ss_a, ss_b)

        assert collisions == 0
        for acc in (pkd_hd, h1_hd, m2_hd, h2_hd, ss_hd):
            assert 0.47 <= (acc / n_iso) <= 0.53
        print(
            f"{desc:25s}   {pkd_hd / n_iso * 100:9.2f}%    {h1_hd / n_iso * 100:6.2f}%   "
            f"{m2_hd / n_iso * 100:15.2f}%    {h2_hd / n_iso * 100:6.2f}%   {ss_hd / n_iso * 100:9.2f}%    {collisions:4d} / {n_iso}"
        )

    # Cross-stage domain separation on identical (seed, ctx)
    stage_hd = 0.0
    for _ in range(n_iso):
        seed = rng.randbytes(64)
        ctx = rng.randbytes(97)
        s_cloak = origami_derive(b"OHQC-OML-v1-CLOAK", seed, ctx, 64)
        s_comb = origami_derive(b"OHQC-OML-v1-COMB", seed, ctx, 64)
        stage_hd += hamming_ratio(s_cloak, s_comb)
    stage_hd /= n_iso
    assert 0.47 <= stage_hd <= 0.53
    print(f"  Cross-stage CLOAK vs COMB domain separation on identical (seed, ctx) : mean HD = {stage_hd * 100:.2f}%")


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]
    rng = random.Random(0x434C4F414B534143)
    check_balance_chi2_and_nonaffinity(rng, quick)
    check_cloak_and_comb_sac(rng, quick)
    check_cross_suite_isolation(rng, quick)
    print("\nALL ORIGAMI-512 CLOAKING BALANCE, NON-AFFINITY, SAC, AND DOMAIN ISOLATION CHECKS PASSED.")


if __name__ == "__main__":
    main()
