#!/usr/bin/env python3
"""Independent Self-Contained Pure-Python Canonical KAT, Dual Canonicality, and
Implicit-Rejection Verifier for OHQC-OML-{1,3,5} and NIST FIPS 203 ML-KEM-{768,1024}.

Independently implements from specification first principles (zero external
library imports beyond the Python standard library):
  1. OrigamiPermute512 / Inv, OrigamiDerive, OrigamiAONT / Inv, OrigamiAcc,
     192-bit fixed-point Robert Floyd fixed-weight sampling, GF(2)[X]/(X^n - 1)
     cyclic multiplication, RS o Dup_m-RM(1, 7) codecs over GF(2^8) (0x11B,
     alpha = 0x03), and OHQC-{1,3,5} KeyGenDerand / EncapsDerand / Decaps.
  2. NIST FIPS 203 (August 2024) ML-KEM-768 and ML-KEM-1024 KeyGen_internal,
     Encaps_internal (with constant-time < 3329 modulus check), and
     Decaps_internal (unconditional FO re-encryption + J(z || c) rejection).
  3. OHQC-OML-{1,3,5} dual-strand interlocking, Origami-512 ct_2 cloaking,
     transcript-bound split-PRF combiner, non-canonical pk_1 / pk_2 rejection,
     and ct_1 / ct_2 tamper implicit-rejection digests across all 10 ML-KEM and
     15 OHQC-OML canonical KAT vectors.
  4. Invokes `go test -run TestCanonicalKAT` in the module root whenever
     `ohqc_oml.go` is present.

Usage:
    python3 analysis/kat_consistency.py [--quick]
"""

import hashlib
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

MASK64 = 0xFFFFFFFFFFFFFFFF
MASK32 = 0xFFFFFFFF

# ============================================================================
# 1. Pure-Python Origami-512 & OHQC-{1,3,5} Reference Implementation
# ============================================================================

OHQC_PARAMS = {
    "OHQC-1": {
        "name": "OHQC-1", "n": 17669, "w": 277, "top_mask": 0x1F, "u_bytes": 2209,
        "omega": 67, "omega_r": 76, "omega_e": 76, "n1": 46, "k": 16, "delta": 15,
        "m_dup": 3, "v_words": 276, "v_bytes": 2208, "pk_bytes": 2241, "ct_bytes": 4433,
        "coins_bytes": 32,
    },
    "OHQC-3": {
        "name": "OHQC-3", "n": 35851, "w": 561, "top_mask": 0x7FF, "u_bytes": 4482,
        "omega": 101, "omega_r": 114, "omega_e": 114, "n1": 56, "k": 24, "delta": 16,
        "m_dup": 5, "v_words": 560, "v_bytes": 4480, "pk_bytes": 4514, "ct_bytes": 8978,
        "coins_bytes": 40,
    },
    "OHQC-5": {
        "name": "OHQC-5", "n": 57637, "w": 901, "top_mask": 0x1FFFFFFFFF, "u_bytes": 7205,
        "omega": 132, "omega_r": 150, "omega_e": 150, "n1": 90, "k": 32, "delta": 29,
        "m_dup": 5, "v_words": 900, "v_bytes": 7200, "pk_bytes": 7237, "ct_bytes": 14421,
        "coins_bytes": 48,
    },
}

ROUNDS = 16
LANE_ROT = [0, 11, 23, 37, 7, 19, 31, 43]
ARX_ROT0 = [13, 29, 41, 53]
ARX_ROT1 = [17, 31, 47, 59]
ARX_ROT2 = [19, 37, 43, 61]
AONT_TAU = [
    0x9E3779B97F4A7C15,
    0xB7E151628AED2A6B,
    0xD1B54A32D192ED03,
    0x94D049BB133111EB,
]
AONT_DOM0 = 0x4F485143414F4E54
AONT_DOM1 = 0x56312D42494A4543


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def sha3_512(data: bytes) -> bytes:
    return hashlib.sha3_512(data).digest()


def shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rotl64(x: int, r: int) -> int:
    r &= 63
    return (x & MASK64) if r == 0 else (((x << r) | ((x & MASK64) >> (64 - r))) & MASK64)


def rotr64(x: int, r: int) -> int:
    r &= 63
    return (x & MASK64) if r == 0 else ((((x & MASK64) >> r) | (x << (64 - r))) & MASK64)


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


def fold1d(x: int, tau: int) -> int:
    x &= MASK64
    return ((tau - 1 - x) & MASK64) if x < tau else x


def tstep64_inv(y: int, c: int) -> int:
    x = 0
    for _ in range(64):
        x = (y - (((x * x) & MASK64) | c)) & MASK64
    return x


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


def origami_permute512_inv(st: list[int]) -> None:
    for r in range(ROUNDS - 1, -1, -1):
        for j in range(4):
            st[j + 4] = rotr64(st[j + 4] ^ st[j], ARX_ROT2[j])
            st[j] = (st[j] - st[j + 4]) & MASK64
        for j in range(2):
            st[4 * j + 3] = rotr64(st[4 * j + 3] ^ st[4 * j + 1], ARX_ROT1[2 * j + 1])
            st[4 * j + 1] = (st[4 * j + 1] - st[4 * j + 3]) & MASK64
            st[4 * j + 2] = rotr64(st[4 * j + 2] ^ st[4 * j + 0], ARX_ROT1[2 * j])
            st[4 * j + 0] = (st[4 * j + 0] - st[4 * j + 2]) & MASK64
        for j in range(4):
            st[2 * j + 1] = rotr64(st[2 * j + 1] ^ st[2 * j], ARX_ROT0[j])
            st[2 * j] = (st[2 * j] - st[2 * j + 1]) & MASK64
        tp = TAU_PAIR[r]
        for j in range(4):
            if ((st[2 * j] + st[2 * j + 1]) & MASK64) < tp:
                st[2 * j], st[2 * j + 1] = st[2 * j + 1], st[2 * j]
        base = r * 8
        for i in range(8):
            x = fold1d(st[i], TAU_1D[base + i])
            x = bitrev64(rotr64(x, LANE_ROT[i]))
            st[i] = tstep64_inv(x, TSTEP_CONST[base + i]) ^ ROUND_CONST[base + i]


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
        0x4F4851432D4F5249, 0x47414D492D535452, len(domain_tag),
        len(seed) ^ ((len(context) & MASK32) << 32),
        0x243F6A8885A308D3, 0x13198A2E03707344, 0xA4093822299F31D0, 0x082EFA98EC4E6C89,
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
    for ctr in range((out_bytes + 31) // 32):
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


def _derive_aont_keys(param_tag: bytes, pk_digest: bytes, salt: bytes):
    km = shake256(b"OHQC-v1-AONT" + param_tag + pk_digest + salt, 64)
    return list(struct.unpack_from("<4Q", km, 0)), list(struct.unpack_from("<4Q", km, 32))


def origami_aont(m_bytes: bytes, param_tag: bytes, pk_digest: bytes, salt: bytes) -> bytes:
    K, M = _derive_aont_keys(param_tag, pk_digest, salt)
    kw = len(m_bytes) // 8
    w = list(struct.unpack(f"<{kw}Q", m_bytes))
    if kw == 2:
        l, r = (w[0] + K[0]) & MASK64, (w[1] + K[1]) & MASK64
        for rnd in range(8):
            st = [r, K[0], K[1], K[2], K[3], M[0] ^ M[1], AONT_DOM0 ^ 128 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            l, r = r, (((l + f) & MASK64) if (rnd & 1) == 0 else (l ^ f))
        res = [fold1d(l ^ M[0], AONT_TAU[0]), fold1d(r ^ M[1], AONT_TAU[1])]
    elif kw == 3:
        w0, w1, w2 = (w[0] + K[0]) & MASK64, (w[1] + K[1]) & MASK64, (w[2] + K[2]) & MASK64
        for rnd in range(12):
            st = [w1, w2, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 192 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            w0, w1, w2 = w1, w2, (((w0 + f) & MASK64) if (rnd & 1) == 0 else (w0 ^ f))
        res = [fold1d(w0 ^ M[0], AONT_TAU[0]), fold1d(w1 ^ M[1], AONT_TAU[1]), fold1d(w2 ^ M[2], AONT_TAU[2])]
    else:
        l0, l1 = (w[0] + K[0]) & MASK64, (w[1] + K[1]) & MASK64
        r0, r1 = (w[2] + K[2]) & MASK64, (w[3] + K[3]) & MASK64
        for rnd in range(8):
            st = [r0, r1, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 256 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            l0, l1, r0, r1 = r0, r1, (l0 + (st[0] ^ st[4])) & MASK64, l1 ^ (st[1] ^ st[5])
        res = [fold1d(l0 ^ M[0], AONT_TAU[0]), fold1d(l1 ^ M[1], AONT_TAU[1]), fold1d(r0 ^ M[2], AONT_TAU[2]), fold1d(r1 ^ M[3], AONT_TAU[3])]
    return struct.pack(f"<{kw}Q", *res)


def origami_aont_inv(mp_bytes: bytes, param_tag: bytes, pk_digest: bytes, salt: bytes) -> bytes:
    K, M = _derive_aont_keys(param_tag, pk_digest, salt)
    kw = len(mp_bytes) // 8
    mp = list(struct.unpack(f"<{kw}Q", mp_bytes))
    if kw == 2:
        l, r = fold1d(mp[0], AONT_TAU[0]) ^ M[0], fold1d(mp[1], AONT_TAU[1]) ^ M[1]
        for rnd in range(7, -1, -1):
            st = [l, K[0], K[1], K[2], K[3], M[0] ^ M[1], AONT_DOM0 ^ 128 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            r, l = l, (((r - f) & MASK64) if (rnd & 1) == 0 else (r ^ f))
        res = [(l - K[0]) & MASK64, (r - K[1]) & MASK64]
    elif kw == 3:
        w0, w1, w2 = fold1d(mp[0], AONT_TAU[0]) ^ M[0], fold1d(mp[1], AONT_TAU[1]) ^ M[1], fold1d(mp[2], AONT_TAU[2]) ^ M[2]
        for rnd in range(11, -1, -1):
            st = [w0, w1, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 192 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            f = st[0] ^ st[4]
            w2, w1, w0 = w1, w0, (((w2 - f) & MASK64) if (rnd & 1) == 0 else (w2 ^ f))
        res = [(w0 - K[0]) & MASK64, (w1 - K[1]) & MASK64, (w2 - K[2]) & MASK64]
    else:
        l0, l1 = fold1d(mp[0], AONT_TAU[0]) ^ M[0], fold1d(mp[1], AONT_TAU[1]) ^ M[1]
        r0, r1 = fold1d(mp[2], AONT_TAU[2]) ^ M[2], fold1d(mp[3], AONT_TAU[3]) ^ M[3]
        for rnd in range(7, -1, -1):
            st = [l0, l1, K[0], K[1], K[2], K[3], AONT_DOM0 ^ 256 ^ rnd, AONT_DOM1 ^ bitrev64(rnd)]
            origami_permute512(st)
            r0, r1, l0, l1 = l0, l1, (r0 - (st[0] ^ st[4])) & MASK64, r1 ^ (st[1] ^ st[5])
        res = [(l0 - K[0]) & MASK64, (l1 - K[1]) & MASK64, (r0 - K[2]) & MASK64, (r1 - K[3]) & MASK64]
    return struct.pack(f"<{kw}Q", *res)


def _absorb_bytes_256(st: list[int], data: bytes) -> None:
    full = len(data) // 32
    for b in range(full):
        off = b * 32
        for w in range(4):
            st[w] ^= struct.unpack_from("<Q", data, off + w * 8)[0]
        origami_permute512(st)
    rem = len(data) - full * 32
    tail = bytearray(32)
    if rem > 0:
        tail[:rem] = data[full * 32 :]
    tail[rem] = 0x80
    for w in range(4):
        st[w] ^= struct.unpack_from("<Q", tail, w * 8)[0]
    origami_permute512(st)


def origami_acc(u_bytes: bytes, v_bytes: bytes, rho_orig: list[int]) -> list[int]:
    st = list(rho_orig)
    st[4] ^= 0x4F48514341434331
    origami_permute512(st)
    _absorb_bytes_256(st, u_bytes)
    st[4] ^= 0x4F48514341434332
    origami_permute512(st)
    _absorb_bytes_256(st, v_bytes)
    st[4] ^= 0x8000000000000000 ^ ((len(u_bytes) & MASK32) << 32) ^ (len(v_bytes) & MASK32)
    origami_permute512(st)
    t0 = st[:4]
    origami_permute512(st)
    return t0 + st[:4]


def sample_fixed_weight_ct(domain_tag: bytes, seed: bytes, context: bytes, n: int, omega: int, w_count: int) -> list[int]:
    stream = origami_derive(domain_tag, seed, context, 24 * omega)
    pos = [0] * omega
    for k in range(omega):
        m = n - omega + k
        w0, w1, w2 = struct.unpack_from("<3Q", stream, k * 24)
        r = ((w0 | (w1 << 64) | (w2 << 128)) * (m + 1)) >> 192
        pos[k] = m if r in pos[:k] else r
    pos.sort()
    words = [0] * w_count
    for p in pos:
        words[p >> 6] |= 1 << (p & 63)
    return words


def clmul_mod_cyclic(a_words: list[int], b_words: list[int], n: int, w_count: int) -> list[int]:
    a_int = 0
    for i, w in enumerate(a_words):
        a_int |= (w & MASK64) << (64 * i)
    b_int = 0
    for i, w in enumerate(b_words):
        b_int |= (w & MASK64) << (64 * i)
    # Always iterate set bits of the sparser operand for fast pure-Python execution
    if a_int.bit_count() < b_int.bit_count():
        a_int, b_int = b_int, a_int
    prod = 0
    x = b_int
    while x:
        lsb = x & -x
        prod ^= a_int << (lsb.bit_length() - 1)
        x ^= lsb
    res = (prod & ((1 << n) - 1)) ^ (prod >> n)
    return [(res >> (64 * i)) & MASK64 for i in range(w_count)]


def pack_poly_n(words: list[int], u_bytes: int) -> bytes:
    return struct.pack(f"<{len(words)}Q", *(w & MASK64 for w in words))[:u_bytes]


def unpack_poly_n(buf: bytes, u_bytes: int, w_count: int, top_mask: int) -> list[int]:
    padded = buf + b"\x00" * (w_count * 8 - u_bytes)
    words = list(struct.unpack(f"<{w_count}Q", padded))
    words[w_count - 1] &= top_mask
    return words


def gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


GF_EXP = [1] * 512
GF_INV = [0] * 256
_cur = 1
for _idx in range(1, 512):
    _cur = gf_mul(_cur, 0x03)
    GF_EXP[_idx] = _cur
for _x in range(1, 256):
    _r, _b, _e = 1, _x, 254
    while _e:
        if _e & 1:
            _r = gf_mul(_r, _b)
        _b = gf_mul(_b, _b)
        _e >>= 1
    GF_INV[_x] = _r


def _build_rs_gen(delta: int) -> list[int]:
    g = [1]
    for j in range(1, 2 * delta + 1):
        root = GF_EXP[j % 255]
        ng = [0] * (len(g) + 1)
        for i, c in enumerate(g):
            ng[i] ^= gf_mul(c, root)
            ng[i + 1] ^= c
        g = ng
    return g


RS_GEN = {d: _build_rs_gen(d) for d in (15, 16, 29)}


def rs_encode(msg: bytes, n1: int, k: int, delta: int) -> bytes:
    red = n1 - k
    g = RS_GEN[delta]
    cw = bytearray(n1)
    for i in range(k):
        gate = msg[k - 1 - i] ^ cw[red - 1]
        for j in range(red - 1, 0, -1):
            cw[j] = cw[j - 1] ^ gf_mul(gate, g[j])
        cw[0] = gf_mul(gate, g[0])
    cw[red:n1] = msg
    return bytes(cw)


def rs_decode_ct(rx: bytes, n1: int, k: int, delta: int) -> tuple[bytes, bool]:
    two_d = 2 * delta
    syn = [0] * two_d
    for j in range(two_d):
        aj = GF_EXP[(j + 1) % 255]
        acc = 0
        for u in range(n1 - 1, -1, -1):
            acc = gf_mul(acc, aj) ^ rx[u]
        syn[j] = acc
    C = [1] + [0] * two_d
    B = [1] + [0] * two_d
    L = 0
    b_val = 1
    for n in range(two_d):
        d = syn[n]
        for i in range(1, L + 1):
            d ^= gf_mul(C[i], syn[n - i])
        T = list(C)
        coef = gf_mul(d, GF_INV[b_val])
        B = [0] + B[:-1]
        if d != 0:
            for i in range(two_d + 1):
                C[i] ^= gf_mul(coef, B[i])
            if 2 * L <= n:
                B, L, b_val = T, n + 1 - L, d
    deg_ok = L <= delta
    corr = bytearray(rx)
    roots_found = 0
    den_zero = False
    omega = [0] * delta
    for j in range(delta):
        s = 0
        for t in range(j + 1):
            s ^= gf_mul(C[t], syn[j - t])
        omega[j] = s
    for u in range(n1):
        x_inv = GF_EXP[(255 - (u % 255)) % 255]
        eval_c = 0
        for i in range(delta, -1, -1):
            eval_c = gf_mul(eval_c, x_inv) ^ C[i]
        is_root = eval_c == 0
        if is_root:
            roots_found += 1
        num = 0
        for j in range(delta - 1, -1, -1):
            num = gf_mul(num, x_inv) ^ omega[j]
        x_inv_sq = gf_mul(x_inv, x_inv)
        den, x_pow = 0, 1
        for i in range(1, delta + 1, 2):
            den ^= gf_mul(C[i], x_pow)
            x_pow = gf_mul(x_pow, x_inv_sq)
        if is_root and den == 0:
            den_zero = True
        if is_root and den != 0:
            corr[u] ^= gf_mul(num, GF_INV[den])
    syn_re = 0
    for j in range(two_d):
        aj = GF_EXP[(j + 1) % 255]
        acc = 0
        for u in range(n1 - 1, -1, -1):
            acc = gf_mul(acc, aj) ^ corr[u]
        syn_re |= acc
    return bytes(corr[n1 - k : n1]), (deg_ok and roots_found == L and not den_zero and syn_re == 0)


RM_CODEWORDS = []
for _b in range(256):
    _b7, _idx7 = (_b >> 7) & 1, _b & 0x7F
    _w0 = _w1 = 0
    for _j in range(64):
        _w0 |= (_b7 ^ ((_idx7 & _j).bit_count() & 1)) << _j
        _w1 |= (_b7 ^ ((_idx7 & (_j + 64)).bit_count() & 1)) << _j
    RM_CODEWORDS.append((_w0, _w1))


def encode_rs_rm(mp: bytes, p: dict) -> list[int]:
    cw = rs_encode(mp, p["n1"], p["k"], p["delta"])
    words = []
    for sym in cw:
        w0, w1 = RM_CODEWORDS[sym]
        for _ in range(p["m_dup"]):
            words.append(w0)
            words.append(w1)
    return words


def decode_rs_rm_ct(words: list[int], p: dict) -> tuple[bytes, bool]:
    rx = bytearray(p["n1"])
    w_off = 0
    for sym in range(p["n1"]):
        h = [0] * 128
        for _ in range(p["m_dup"]):
            lo, hi = words[w_off], words[w_off + 1]
            w_off += 2
            for j in range(64):
                h[j] += 1 - 2 * ((lo >> j) & 1)
                h[j + 64] += 1 - 2 * ((hi >> j) & 1)
        for step in (1, 2, 4, 8, 16, 32, 64):
            for i in range(0, 128, 2 * step):
                for j in range(i, i + step):
                    u, v = h[j], h[j + step]
                    h[j], h[j + step] = u + v, u - v
        best_abs, best_idx, best_neg = -1, 0, 0
        for u in range(128):
            val = h[u]
            av = abs(val)
            if av > best_abs:
                best_abs, best_idx, best_neg = av, u, (1 if val < 0 else 0)
        rx[sym] = best_idx | (best_neg << 7)
    return rs_decode_ct(bytes(rx), p["n1"], p["k"], p["delta"])


def ohqc_keygen_derand(dk_seed: bytes, p: dict) -> dict:
    ptag = p["name"].encode()
    seed_pk = shake256(b"OHQC-v1-DK-PKSEED" + ptag + dk_seed, 32)
    sk_seed = shake256(b"OHQC-v1-DK-SKSEED" + ptag + dk_seed, 32)
    z = shake256(b"OHQC-v1-DK-Z" + ptag + dk_seed, 32)
    blind_seed = shake256(b"OHQC-v1-DK-BLIND" + ptag + dk_seed, 32)
    h = unpack_poly_n(origami_derive(b"OHQC-v1-PK-H", seed_pk, ptag, p["u_bytes"]), p["u_bytes"], p["w"], p["top_mask"])
    x = sample_fixed_weight_ct(b"OHQC-v1-SK-X", sk_seed, ptag, p["n"], p["omega"], p["w"])
    y = sample_fixed_weight_ct(b"OHQC-v1-SK-Y", sk_seed, ptag, p["n"], p["omega"], p["w"])
    hy = clmul_mod_cyclic(h, y, p["n"], p["w"])
    s = [(x[i] ^ hy[i]) & MASK64 for i in range(p["w"])]
    s[p["w"] - 1] &= p["top_mask"]
    pk_bytes = seed_pk + pack_poly_n(s, p["u_bytes"])
    pk_digest = shake256(b"OHQC-v1-PKDIGEST" + pk_bytes, 32)
    return {"dk_seed": dk_seed, "pk_bytes": pk_bytes, "pk_digest": pk_digest, "h": h, "s": s, "x": x, "y": y, "z": z, "blind_seed": blind_seed}


def ohqc_parse_pk(pk_bytes: bytes, p: dict) -> dict:
    if len(pk_bytes) != p["pk_bytes"]:
        raise ValueError("bad OHQC pk length")
    unused_mask = (0xFF << (p["n"] & 7)) & 0xFF
    if (pk_bytes[-1] & unused_mask) != 0:
        raise ValueError("non-canonical OHQC pk")
    seed_pk = pk_bytes[:32]
    h = unpack_poly_n(origami_derive(b"OHQC-v1-PK-H", seed_pk, p["name"].encode(), p["u_bytes"]), p["u_bytes"], p["w"], p["top_mask"])
    s = unpack_poly_n(pk_bytes[32:], p["u_bytes"], p["w"], p["top_mask"])
    return {"pk_bytes": pk_bytes, "pk_digest": shake256(b"OHQC-v1-PKDIGEST" + pk_bytes, 32), "h": h, "s": s}


def _ohqc_encrypt(pk: dict, m: bytes, salt: bytes, enc_seed: bytes, p: dict) -> tuple[bytes, bytes]:
    ptag = p["name"].encode()
    r1 = sample_fixed_weight_ct(b"OHQC-v1-R1", enc_seed, ptag + salt, p["n"], p["omega_r"], p["w"])
    r2 = sample_fixed_weight_ct(b"OHQC-v1-R2", enc_seed, ptag + salt, p["n"], p["omega_r"], p["w"])
    e_ctx = ptag + pk["pk_digest"] + salt + pack_poly_n(r1, p["u_bytes"]) + pack_poly_n(r2, p["u_bytes"])
    e = sample_fixed_weight_ct(b"OHQC-v1-E", enc_seed, e_ctx, p["n"], p["omega_e"], p["w"])
    hr2 = clmul_mod_cyclic(pk["h"], r2, p["n"], p["w"])
    u = [(r1[i] ^ hr2[i]) & MASK64 for i in range(p["w"])]
    u[p["w"] - 1] &= p["top_mask"]
    m_enc = encode_rs_rm(origami_aont(m, ptag, pk["pk_digest"], salt), p)
    sr2 = clmul_mod_cyclic(pk["s"], r2, p["n"], p["w"])
    v = [(m_enc[i] ^ sr2[i] ^ e[i]) & MASK64 for i in range(p["v_words"])]
    return pack_poly_n(u, p["u_bytes"]), struct.pack(f"<{len(v)}Q", *v)


def ohqc_encaps_derand(pk_bytes: bytes, coins: bytes, p: dict) -> tuple[bytes, bytes]:
    pk = ohqc_parse_pk(pk_bytes, p)
    m, salt = coins[: p["k"]], coins[p["k"] :]
    enc_seed = shake256(b"OHQC-v1-G" + p["name"].encode() + pk["pk_digest"] + salt + m, 64)
    u_raw, v_raw = _ohqc_encrypt(pk, m, salt, enc_seed, p)
    ct_bytes = u_raw + v_raw + salt
    ss = shake256(b"OHQC-v1-KREAL" + p["name"].encode() + pk["pk_digest"] + m + ct_bytes, 32)
    return ct_bytes, ss


def ohqc_decaps(sk: dict, ct_bytes: bytes, p: dict) -> bytes:
    ptag = p["name"].encode()
    u_raw = ct_bytes[: p["u_bytes"]]
    v_raw = ct_bytes[p["u_bytes"] : p["u_bytes"] + p["v_bytes"]]
    salt = ct_bytes[p["u_bytes"] + p["v_bytes"] :]
    canon_ok = (u_raw[-1] & ((0xFF << (p["n"] & 7)) & 0xFF)) == 0
    u = unpack_poly_n(u_raw, p["u_bytes"], p["w"], p["top_mask"])
    v = list(struct.unpack(f"<{p['v_words']}Q", v_raw))
    yu = clmul_mod_cyclic(sk["y"], u, p["n"], p["w"])
    w = [(v[i] ^ yu[i]) & MASK64 for i in range(p["v_words"])]
    mp, rs_ok = decode_rs_rm_ct(w, p)
    m = origami_aont_inv(mp, ptag, sk["pk_digest"], salt)
    enc_seed_p = shake256(b"OHQC-v1-G" + ptag + sk["pk_digest"] + salt + m, 64)
    u_p, v_p = _ohqc_encrypt(sk, m, salt, enc_seed_p, p)
    h_ct = shake256(b"OHQC-v1-HCT" + ptag + ct_bytes, 32)
    blind_out = shake256(b"OHQC-v1-BLINDKEY" + ptag + sk["blind_seed"] + h_ct, 128)
    rho_orig = list(struct.unpack_from("<8Q", blind_out, 0))
    rho_keccak = blind_out[64:128]
    orig_eq = origami_acc(u_raw, v_raw, rho_orig) == origami_acc(u_p, v_p, rho_orig)
    kmac_eq = (
        shake256(b"OHQC-v1-KMAC" + ptag + rho_keccak + u_raw + v_raw, 64)
        == shake256(b"OHQC-v1-KMAC" + ptag + rho_keccak + u_p + v_p, 64)
    )
    if orig_eq and kmac_eq and canon_ok and rs_ok:
        return shake256(b"OHQC-v1-KREAL" + ptag + sk["pk_digest"] + m + ct_bytes, 32)
    return shake256(b"OHQC-v1-KREJ" + ptag + sk["pk_digest"] + sk["z"] + ct_bytes, 32)


# ============================================================================
# 2. Pure-Python NIST FIPS 203 ML-KEM-{768,1024} & OHQC-OML-{1,3,5}
# ============================================================================

MLKEM_N = 256
MLKEM_Q = 3329
MLKEM_INV128 = 3303
MLKEM_PARAMS = {
    "ML-KEM-768": {"k": 3, "du": 10, "dv": 4, "ek_bytes": 1184, "dk_bytes": 2400, "ct_bytes": 1088},
    "ML-KEM-1024": {"k": 4, "du": 11, "dv": 5, "ek_bytes": 1568, "dk_bytes": 3168, "ct_bytes": 1568},
}


def _bitrev7(x: int) -> int:
    r = 0
    for i in range(7):
        r = (r << 1) | ((x >> i) & 1)
    return r


ZETAS = [pow(17, _bitrev7(k), MLKEM_Q) for k in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, MLKEM_Q) for i in range(128)]


def _mlkem_encode(f: list[int], d: int) -> bytes:
    out = bytearray(32 * d)
    mask = (1 << d) - 1
    for i, coeff in enumerate(f):
        a = coeff & mask if d < 12 else coeff
        base = i * d
        for j in range(d):
            if (a >> j) & 1:
                idx = base + j
                out[idx >> 3] |= 1 << (idx & 7)
    return bytes(out)


def _mlkem_decode(b: bytes, d: int) -> tuple[list[int], bool]:
    f = [0] * MLKEM_N
    canon_ok = True
    for i in range(MLKEM_N):
        val = 0
        base = i * d
        for j in range(d):
            idx = base + j
            val |= ((b[idx >> 3] >> (idx & 7)) & 1) << j
        if d == 12:
            if val >= MLKEM_Q:
                canon_ok = False
            f[i] = val % MLKEM_Q
        else:
            f[i] = val
    return f, canon_ok


def _mlkem_sample_ntt(rho: bytes, j_col: int, i_row: int) -> list[int]:
    inp = rho + bytes([j_col, i_row])
    xof_len = 840
    while True:
        stream = hashlib.shake_128(inp).digest(xof_len)
        a: list[int] = []
        off = 0
        while off + 3 <= len(stream) and len(a) < MLKEM_N:
            b0, b1, b2 = stream[off], stream[off + 1], stream[off + 2]
            off += 3
            d1 = b0 | ((b1 & 0x0F) << 8)
            d2 = (b1 >> 4) | (b2 << 4)
            if d1 < MLKEM_Q:
                a.append(d1)
            if len(a) < MLKEM_N and d2 < MLKEM_Q:
                a.append(d2)
        if len(a) == MLKEM_N:
            return a
        xof_len += 336


def _mlkem_cbd2(s: bytes, nonce: int) -> list[int]:
    buf = shake256(s + bytes([nonce]), 128)
    f = [0] * MLKEM_N
    for i in range(128):
        bv = buf[i]
        f[2 * i] = (((bv & 1) + ((bv >> 1) & 1)) - (((bv >> 2) & 1) + ((bv >> 3) & 1))) % MLKEM_Q
        f[2 * i + 1] = ((((bv >> 4) & 1) + ((bv >> 5) & 1)) - (((bv >> 6) & 1) + ((bv >> 7) & 1))) % MLKEM_Q
    return f


def _mlkem_ntt(f_in: list[int]) -> list[int]:
    f = list(f_in)
    idx, length = 1, 128
    while length >= 2:
        for start in range(0, MLKEM_N, 2 * length):
            zeta = ZETAS[idx]
            idx += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % MLKEM_Q
                f[j + length] = (f[j] - t) % MLKEM_Q
                f[j] = (f[j] + t) % MLKEM_Q
        length //= 2
    return f


def _mlkem_inv_ntt(f_in: list[int]) -> list[int]:
    f = list(f_in)
    idx, length = 127, 2
    while length <= 128:
        for start in range(0, MLKEM_N, 2 * length):
            zeta = ZETAS[idx]
            idx -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % MLKEM_Q
                f[j + length] = (zeta * (f[j + length] - t)) % MLKEM_Q
        length *= 2
    return [(x * MLKEM_INV128) % MLKEM_Q for x in f]


def _mlkem_mul_ntts(f: list[int], g: list[int]) -> list[int]:
    h = [0] * MLKEM_N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % MLKEM_Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % MLKEM_Q
    return h


def mlkem_keygen_internal(d: bytes, z: bytes, mp: dict) -> tuple[bytes, bytes]:
    k = mp["k"]
    g_out = sha3_512(d + bytes([k]))
    rho, sigma = g_out[:32], g_out[32:]
    a_hat = [[_mlkem_sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]
    s_hat = [_mlkem_ntt(_mlkem_cbd2(sigma, i)) for i in range(k)]
    e_hat = [_mlkem_ntt(_mlkem_cbd2(sigma, k + i)) for i in range(k)]
    t_hat = []
    for i in range(k):
        acc = list(e_hat[i])
        for j in range(k):
            p = _mlkem_mul_ntts(a_hat[i][j], s_hat[j])
            acc = [(acc[m] + p[m]) % MLKEM_Q for m in range(MLKEM_N)]
        t_hat.append(acc)
    ek = b"".join(_mlkem_encode(t_hat[i], 12) for i in range(k)) + rho
    dk_pke = b"".join(_mlkem_encode(s_hat[i], 12) for i in range(k))
    return ek, dk_pke + ek + sha3_256(ek) + z


def _kpke_parse_ek(ek: bytes, mp: dict):
    k = mp["k"]
    if len(ek) != mp["ek_bytes"]:
        raise ValueError("bad ML-KEM ek length")
    t_hat = []
    all_ok = True
    for i in range(k):
        poly, ok = _mlkem_decode(ek[384 * i : 384 * (i + 1)], 12)
        all_ok = all_ok and ok
        t_hat.append(poly)
    if not all_ok:
        raise ValueError("non-canonical ML-KEM ek (>= 3329)")
    rho = ek[384 * k :]
    return t_hat, [[_mlkem_sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]


def _kpke_encrypt(ek: bytes, m: bytes, r_coins: bytes, mp: dict) -> bytes:
    k, du, dv = mp["k"], mp["du"], mp["dv"]
    t_hat, a_hat = _kpke_parse_ek(ek, mp)
    y_hat = [_mlkem_ntt(_mlkem_cbd2(r_coins, i)) for i in range(k)]
    e1 = [_mlkem_cbd2(r_coins, k + i) for i in range(k)]
    e2 = _mlkem_cbd2(r_coins, 2 * k)
    u = []
    for i in range(k):
        acc = [0] * MLKEM_N
        for j in range(k):
            p = _mlkem_mul_ntts(a_hat[j][i], y_hat[j])
            acc = [(acc[idx] + p[idx]) % MLKEM_Q for idx in range(MLKEM_N)]
        inv = _mlkem_inv_ntt(acc)
        u.append([(inv[idx] + e1[i][idx]) % MLKEM_Q for idx in range(MLKEM_N)])
    m_bits, _ = _mlkem_decode(m, 1)
    mu = [(b * MLKEM_Q + 1) >> 1 for b in m_bits]
    v_hat = [0] * MLKEM_N
    for i in range(k):
        p = _mlkem_mul_ntts(t_hat[i], y_hat[i])
        v_hat = [(v_hat[idx] + p[idx]) % MLKEM_Q for idx in range(MLKEM_N)]
    v_inv = _mlkem_inv_ntt(v_hat)
    v = [(v_inv[idx] + e2[idx] + mu[idx]) % MLKEM_Q for idx in range(MLKEM_N)]
    c1 = b"".join(_mlkem_encode([(((x << du) + 1664) // MLKEM_Q) & ((1 << du) - 1) for x in u[i]], du) for i in range(k))
    c2 = _mlkem_encode([(((x << dv) + 1664) // MLKEM_Q) & ((1 << dv) - 1) for x in v], dv)
    return c1 + c2


def mlkem_encaps_internal(ek: bytes, m: bytes, mp: dict) -> tuple[bytes, bytes]:
    g_out = sha3_512(m + sha3_256(ek))
    return _kpke_encrypt(ek, m, g_out[32:], mp), g_out[:32]


def mlkem_decaps_internal(dk: bytes, c: bytes, mp: dict) -> bytes:
    k, du, dv = mp["k"], mp["du"], mp["dv"]
    dk_pke = dk[: 384 * k]
    ek_pke = dk[384 * k : 768 * k + 32]
    h = dk[768 * k + 32 : 768 * k + 64]
    z = dk[768 * k + 64 : 768 * k + 96]
    c1_len = 32 * du
    u = []
    for i in range(k):
        uc, _ = _mlkem_decode(c[i * c1_len : (i + 1) * c1_len], du)
        u.append([(x * MLKEM_Q + (1 << (du - 1))) >> du for x in uc])
    vc, _ = _mlkem_decode(c[k * c1_len :], dv)
    v = [(x * MLKEM_Q + (1 << (dv - 1))) >> dv for x in vc]
    s_hat = [_mlkem_decode(dk_pke[384 * i : 384 * (i + 1)], 12)[0] for i in range(k)]
    acc = [0] * MLKEM_N
    for i in range(k):
        p = _mlkem_mul_ntts(s_hat[i], _mlkem_ntt(u[i]))
        acc = [(acc[idx] + p[idx]) % MLKEM_Q for idx in range(MLKEM_N)]
    inv = _mlkem_inv_ntt(acc)
    w = [(v[idx] - inv[idx]) % MLKEM_Q for idx in range(MLKEM_N)]
    m_prime = _mlkem_encode([(((x << 1) + 1664) // MLKEM_Q) & 1 for x in w], 1)
    g_out = sha3_512(m_prime + h)
    k_prime, r_prime = g_out[:32], g_out[32:]
    k_bar = shake256(z + c, 32)
    c_prime = _kpke_encrypt(ek_pke, m_prime, r_prime, mp)
    return k_prime if c == c_prime else k_bar


OML_SUITES = {
    "OHQC-OML-1": {"param_id": 1, "ohqc": "OHQC-1", "mlkem": "ML-KEM-768", "pk1": 2241, "pk2": 1184, "pk": 3425, "ct1": 4433, "ct2": 1088, "ct": 5521, "coins1": 32, "coins": 64},
    "OHQC-OML-3": {"param_id": 3, "ohqc": "OHQC-3", "mlkem": "ML-KEM-1024", "pk1": 4514, "pk2": 1568, "pk": 6082, "ct1": 8978, "ct2": 1568, "ct": 10546, "coins1": 40, "coins": 72},
    "OHQC-OML-5": {"param_id": 5, "ohqc": "OHQC-5", "mlkem": "ML-KEM-1024", "pk1": 7237, "pk2": 1568, "pk": 8805, "ct1": 14421, "ct2": 1568, "ct": 15989, "coins1": 48, "coins": 80},
}


def oml_keygen_derand(seed96: bytes, op: dict) -> dict:
    sk1 = ohqc_keygen_derand(seed96[:32], OHQC_PARAMS[op["ohqc"]])
    pk2, dk2 = mlkem_keygen_internal(seed96[32:64], seed96[64:96], MLKEM_PARAMS[op["mlkem"]])
    pk1 = sk1["pk_bytes"]
    pk = pk1 + pk2
    pk_dig = shake256(b"OHQC-OML-v1-PK" + bytes([op["param_id"]]) + pk1 + pk2, 32)
    return {"pk": pk, "pk1": pk1, "pk2": pk2, "dk_seed": seed96, "pk_digest": pk_dig, "sk1": sk1, "dk2": dk2}


def oml_encaps_derand(pk: bytes, coins: bytes, op: dict) -> dict:
    oh_p = OHQC_PARAMS[op["ohqc"]]
    ml_p = MLKEM_PARAMS[op["mlkem"]]
    pid = op["param_id"]
    pk1, pk2 = pk[: op["pk1"]], pk[op["pk1"] :]
    ohqc_parse_pk(pk1, oh_p)
    _kpke_parse_ek(pk2, ml_p)
    ct1, ss1 = ohqc_encaps_derand(pk1, coins[: op["coins1"]], oh_p)
    ct2, ss2 = mlkem_encaps_internal(pk2, coins[op["coins1"] :], ml_p)
    pk_dig = shake256(b"OHQC-OML-v1-PK" + bytes([pid]) + pk1 + pk2, 32)
    h1 = shake256(b"OHQC-OML-v1-CT1" + bytes([pid]) + ct1, 32)
    mask2 = origami_derive(b"OHQC-OML-v1-CLOAK", ss1, bytes([pid]) + pk_dig + h1, op["ct2"])
    ct2_cloaked = bytes(a ^ b for a, b in zip(ct2, mask2))
    h2 = shake256(b"OHQC-OML-v1-CT2" + bytes([pid]) + ct2_cloaked, 32)
    ss = origami_derive(b"OHQC-OML-v1-COMB", ss1 + ss2, bytes([pid]) + pk_dig + h1 + h2, 32)
    return {"ct": ct1 + ct2_cloaked, "ct1": ct1, "ct2_uncloaked": ct2, "ct2_cloaked": ct2_cloaked, "pk_digest": pk_dig, "h1": h1, "h2": h2, "ss1": ss1, "ss2": ss2, "ss": ss}


def oml_decaps(sk: dict, ct: bytes, op: dict) -> bytes:
    pid = op["param_id"]
    ct1, ct2_cloaked = ct[: op["ct1"]], ct[op["ct1"] :]
    ss1 = ohqc_decaps(sk["sk1"], ct1, OHQC_PARAMS[op["ohqc"]])
    h1 = shake256(b"OHQC-OML-v1-CT1" + bytes([pid]) + ct1, 32)
    h2 = shake256(b"OHQC-OML-v1-CT2" + bytes([pid]) + ct2_cloaked, 32)
    mask2 = origami_derive(b"OHQC-OML-v1-CLOAK", ss1, bytes([pid]) + sk["pk_digest"] + h1, op["ct2"])
    ct2_hat = bytes(a ^ b for a, b in zip(ct2_cloaked, mask2))
    ss2 = mlkem_decaps_internal(sk["dk2"], ct2_hat, MLKEM_PARAMS[op["mlkem"]])
    return origami_derive(b"OHQC-OML-v1-COMB", ss1 + ss2, bytes([pid]) + sk["pk_digest"] + h1 + h2, 32)


# ============================================================================
# 3. Canonical Reference KAT Digests (10 ML-KEM + 15 OHQC-OML Vectors)
# ============================================================================

EXPECTED_MLKEM = {
    "ML-KEM-768": [
        ("4dfb6281539b28de9250e4ff67c37e81ef484432d206f327a727190335624f46", "6e6afa5acffcaf4c9368ed54f7448e3ba3b91a59f27d348a2ed7a9761646804b", "ca63de09e952ab6a68578f81d804dd22a0546f903a4f3488fe05a53dc710cb2d", "2ab5c83221e5c34af9f6311eeee77dab3a5c008ef4e819921db4207cc584b88e", "50fa3bd697b6137b27b92fe46d33085d90c73e756853574e819d792ee96f1f04"),
        ("4f8d391d23848b50b4714ffa96ac0e55eba96dca651768a3aa5e9c8da0bf2350", "16849ea64a641e56fc22d27920097ee3f670569fbb1319d96832342888097f18", "0366591a24a63099c90fd36095849a04475130eeb073f0d52da945618c79f092", "e7bec5cd2051a8df29b2bc048c4927158b2c2c746284d56d4392e3f23d6f747f", "6e77e893012e95021434166f89484a63ccb957847ddd24bbc2f9a7f6129bda9f"),
        ("eabd764a0322382379307980d8f472b802417c003f0da3b629e785c67a5a5bee", "2428397e547a37363aed7d96d7d2ad16dd7cdaa7be9d6865016947a58be11493", "015b0400186560f085e05cd02a3a0d9f15f1cfec99c300db2e2abbb25d0e8ca8", "2ce7954a8bade6f4f0ebd86f8b2dfdbef3f716d6c0abaa596dee533365105e7b", "0a49696b93cd06e32f7a939994a8081f81c7db4dfcb704aa27d9ca3d5f5b466c"),
        ("523e3c3f4fb3acacc6cb5817f5c8f0454d1b069d912d8af9cdee1d9a749349b9", "0d9742f013d2c8e91de9cbe860a4acaeff570eaec5e3e6a999ab017714cf6e19", "56ff882ad44b478fc5acfeb5224a909d48c2c4b62034987269f32ab08883453d", "d0eed49c0b124d38aaf239f8fc5293f337d88da758290cdcdcb2dff7c1df8807", "c8bb79636893254cb01d2389cf2d082950bb86b619153dfe028a0f0f3c184bca"),
        ("2150ed8639e23e14e9124bad1ab39ec380e9826b7b42a94bfeae8e7a8763374b", "a8abd73516f5b1d6e765c26603e93538421d9afce2b87a0a2738e8e27c88930d", "af5d6dc22af3a35dc03a41f0abd9b5b55f63247503b29ed813d52b6449a3a568", "5dffcb1f49b9193c4ad931cdc6aeeda1d0692086aba7ef606f554163366c0db9", "d812a52c6e945bf2be72de6afee82711f04fcd0d44fc81489b32dd785cfd5b42"),
    ],
    "ML-KEM-1024": [
        ("d8594a5bf241c6a4cb14219e6dc467bf6c53ac58c300a09ebf3bcc899fea162f", "63ac4bfeda59e33a0318a2b87de35fc0e543cecef5e93b5fd8acabc641942224", "43e36684333586f2fa59d276e2420fe1f638d47526ed1b5088c4162164cf9a9a", "2e2987e2e36556d364f29f1074680e73653902e3dce56fbb9490e1ebd6ccfbfd", "f3eea090a4c1606d178227c028c97d750190437b0c9374af0cd79cf2e5afb34b"),
        ("1053594c7cf76e9f0c7905f593a858acdaad70964c5424ec77e5475a7279912d", "0f3191459ef43969ac948f786040c80a1c81041539e42e6a355fb2b8dbddf8eb", "418efb8bd1c36fb669b8f1e5d0ec310c25f015c30c5cc51dc78f5ca80d880ea9", "383c339983ff2e74e1f36c5d51cfac0016e8289e792dbc6e3a1fba35510b5fb8", "4d2c5ca22416791013519a0de30e78e4de8affe0df6b8d14ef53a383c03d46e4"),
        ("e1ecb611e02d30ea8ab4a04d4acecf66d23ce7cd02a5f917631792fd3ae498c6", "3122ef28e99b5daae881bc3432be831205831893f465c772f21a53e4a148f7ae", "065c346a947000df9a593cb05aaabd44bd2f09c7f9d56815efcd800d2b1c0133", "bf0aa0c3cb773a5adf37def84968bf25b3633226cb5351e9df562e7641fb07db", "81ba845886bfd7e6c6a92f300bd293d60387047b7cbc00173359b72ed4badd09"),
        ("1647095d0e42e56384efe1366f0b10e6f3f82f1d17d33bb7f81fa921900e9277", "7bb47c32480b2b7c637a992dbec6ebce61a11ca9f7741d9e544836a9c1ce65ee", "06f8784798b595ababb33645c38190ac5fc3e3ffc4455a85d9fd00ddc8711663", "49692f454c7b02d16ed960d9bcd25c24418e0854b8efded5a4b6d0036bd88b54", "c3c52e5738c1c8c5e26dab12d72b602a98001bf3b224db8843e15dbffd37f61f"),
        ("96f58074d45820514f781c83ee076ec254660912b17b65c28b6982c288df4079", "7df1e25b16256d732c8555b17d35d62c1ce61a6c00b5e3d22d3e42b7f792aa1c", "c2210417e28eb64e1a97e3475c0384d6cd45544cb450ca2d44db0447e951d667", "bd6a1f0eb0f8e5bd7f600850f7ae527276642f4ed2d1d8f3383b0e842dac94e4", "0f1ed981af9d69358f7c9ba2474bbb643019912990e6f090515f62483f82675b"),
    ],
}

EXPECTED_OML = {
    "OHQC-OML-1": [
        {
            "pk_sha256": "cbb29b1d846cacd854a25e199facc51f6472760168092e1b4439f668d467bf9d",
            "pk1_sha256": "75aeaa8fa27be533aecf45bfb70ebd49657159f46f1232beb8759b12e49cc163",
            "pk2_sha256": "428ae83b6756a6fc772884e5cbe1d33777a282cce2ef0a499ed462a48c1f8a09",
            "ct_sha256": "0fb37de60d55012c224f99f5c1d8a4026df7eb092d75f7f6e14d5c7ac3543f65",
            "ct1_sha256": "b18a7f9dc786f2b4b56cd48b1712f44cf439624a1aede62219b6940bdb3536e1",
            "ct2_uncloaked_sha256": "c4af3cadf8922fa07a6089c34339d2c63cf4515458051e7575dd3144befd5fdf",
            "ct2_cloaked_sha256": "308bb6805e2bfcfe8f178ccf4925ade51c4a6b59af2a2e8ed9561c70b4d99fee",
            "pk_digest": "f85a3fdf1d9cd082994c4b4113b89f7fe32e86ff40c81d3e251cedf504fc971f",
            "h1": "a4d675e46952c0c98f371a335679504390291f3dacf0f2dd497912f2eea5e07c",
            "h2": "d25e9dbcae3f6485724160e621d7c1ccfbbf469bd2af0fff8de34c57a9efac81",
            "ss1": "9ae023b15f34c07d11deb9d1f77a62e9f2048773a02b90d9348817ceec9bbff8",
            "ss2": "ac66375aa3f3640b4569af9288d367d8ef77574ea3b6029bb62a05825ae5d831",
            "ss": "710e5c56724d050a44c6898aa11c050081709756543a5b42c528d6fc0f55d03b",
            "rej_ss_tamper_ct1": "5791abe5dcb8f092d27246b63f77c48fb0798b624b7e4f85644a4b6f6e677b4b",
            "rej_ss_tamper_ct2": "91c4fb5d1c9b96a77322fa78314a39bfc22b1b56bc6466ce0afcd4a0b828df85",
        },
        {
            "pk_sha256": "83a6efcd69d5d73917323f760352c87429c6332be5270878c10ae76579da307f",
            "pk1_sha256": "194a447466a5ef2bac7ca8b2696c504708957bc889c5acce96346b8cd478d98e",
            "pk2_sha256": "e6d561c11d27683d108d33781b12d6635fdf8ed0d438a208e4d24b403f2b9738",
            "ct_sha256": "b64876f6363c58daf09d48bcbf2f65898e8d4846506b8b24b1b9d1bf5e8ee7a7",
            "ct1_sha256": "30aa6018d36b669cbf4e079bdb3779b00a61bf43e2354d91ab6d49fc1728bf99",
            "ct2_uncloaked_sha256": "2f51b0b33e8a5311a0c62b32982509613b48d542ddbefa20859ca5b9e494f195",
            "ct2_cloaked_sha256": "e4a5200918332ce009239741fb51991caa0704ac134ab8f4575e4b365cdb582a",
            "pk_digest": "d11ed421bf174a6785e6a90cc8b88e949fe5c5bed98b79c426a3c722e743ad4e",
            "h1": "2d09ed4325968d1e0a38031f8c281827b0c535016242ebdb907b9cbb94b18d52",
            "h2": "0e2888091596bca8cfab046e882ad590472ec3710c1af89fee3e4578d2902222",
            "ss1": "e9984e14dccda9e4c0be888078564c11240580b28d41812ca44f87d4531455de",
            "ss2": "8a8e815c2b0ddf093a2a1f96859f0ef38958507011228e9162f9bb6620c0471f",
            "ss": "f30d658de6275f450da06ffb41326920fac58957d38cb81bb326c1371bfe397a",
            "rej_ss_tamper_ct1": "eeed1546a3c144e74f5009b8e24f35830c7b98a024c06f87b3d8c2c0c5d08294",
            "rej_ss_tamper_ct2": "c08a2690574c4f47788ea8127f6519a14c72ff6529231897306cf029e712ca87",
        },
        {
            "pk_sha256": "3f57355ac2371c66dd8b816fdd151898977a00663441baff4d5e0c981f560d63",
            "pk1_sha256": "24a50ec19d91a1751225ac1f3f16cccee2877caf0648934c49cabc6a5671e365",
            "pk2_sha256": "dd18d82d0cc5fea9f43ffbf2eaa2679794a662238df5c9eda00c3dc0d7dc3341",
            "ct_sha256": "bf089f8644535354d59f046692131f06553a4dc34ba6c66cc73b212059cf357f",
            "ct1_sha256": "77a62fe46451d73a07e3084a78436a18f4f06ff4f88c4c70b525aea8f67ef45d",
            "ct2_uncloaked_sha256": "1c439eac2d15e7d842e608475ff0c5fec065bfe155a232a85d4a51d70d883a99",
            "ct2_cloaked_sha256": "0121dec0ca1cf420f7e189b995f3542ef79f33e877624ca2b95fc7a0726c3a0b",
            "pk_digest": "4e9c55dd0c1dc11df19bab359aa7c542e1575bd04e790982fff369aa71471ea1",
            "h1": "852b953d5e950917223043cdd69b5b969668d6acb0b59d364f1ec7ffb72cd9dc",
            "h2": "71dceef86e0c67599d0d022c38327874bed329f399d754e154e4d24e2753fac5",
            "ss1": "6e8b1c911fda8a1552f1424194c16442a5b4b08a75ae505aa5d0b689e0ccc173",
            "ss2": "d1f86dec75fc83d42f3d3e5503b1b485b4547f16633c5850ac79b9e7607abc9a",
            "ss": "b8fbcbbef5f796158aaa0e6aca2229505de9b9abc4109ae256a4c485374b0678",
            "rej_ss_tamper_ct1": "300ed6a1ad3a4d5e9bc6afdd2da17104568673e470821df230fc3b80c26ee6d6",
            "rej_ss_tamper_ct2": "43b2b7b4b70860f7d324408469c8f52801b0e72a71eaa74ff7b37206212b646b",
        },
        {
            "pk_sha256": "cd8105c272e203216bb750d7a8da3fe26b2c9e36bb721bfb73cc577f453cbcd4",
            "pk1_sha256": "cc32d1898f898e1c2b9043195907907b482ee7ae0725b0862d25887d13c93bfa",
            "pk2_sha256": "11294d8fcd16b9244bdc504c908c9f03e73f9b16091dc1f1eb1c5b7c9ffcfd4d",
            "ct_sha256": "ad91b97862e31498c37e634e4c776f9f9ce6851c8a566acbb50cc337e792dc0a",
            "ct1_sha256": "50602a1796204c1645b7351841d1cb4e3a4d6a54baa1d66b2ec498bba2860eb4",
            "ct2_uncloaked_sha256": "86d320eb789fbcc6ecb461836b5cd1be61e2bc7b29d683b39018065e93c43819",
            "ct2_cloaked_sha256": "7ef85c6f63fea8f6e49863e7c65336f2fe1f977d7ac783f3e4c181081fd9f5ec",
            "pk_digest": "6978fcce8ab6ef45159672ffca60016cd6270817c766653eba0625152849baf9",
            "h1": "fc4e0ba749c05b2854a868d242b0bad385e235075655619b141aa65695f00cdf",
            "h2": "9c45393ca68857d68a6469cc40a7087786b2de6b4c6e2caeebd17451f416954c",
            "ss1": "6e436f752e01cfc12b4babd41860dd5a5311e465ea9e58e0a6a16d255b0f8ade",
            "ss2": "d4575789b1e32c59d6482a8b315c39077fb58c82f34b07a9b0177c869d6417bb",
            "ss": "0b4823b89cd268210721a27d515b7fe476e38f0c2d8dc89d9060138f1c53844c",
            "rej_ss_tamper_ct1": "50701860b3cebc6cea5e1742a11c70165379607057f0c33830185e085f602cd3",
            "rej_ss_tamper_ct2": "f1a0af036c319c7068d8239d8fb987e5d178d36924bd27d2df6fe8728d84a8de",
        },
        {
            "pk_sha256": "b500b1e7ff307ef814c47c9afb5a65a18fbda57ccee7b8ffd46324db5aeace72",
            "pk1_sha256": "f0ff71aee396c74cb7d5bb2fe82bd63062d4d76080ca0c46b000379868a5b6b1",
            "pk2_sha256": "a004d2e789f7b483379a4a6cc5c1c2acd6cc1004bac6fc0e83921fb34d966843",
            "ct_sha256": "7eb5b8237483a7eed3ff768cd158d7d59facef1576bf16c222d79dde2aa032bd",
            "ct1_sha256": "d57ca78e488b0f855386517298fe0149671413c79ffa24ee3346122dd1ea2793",
            "ct2_uncloaked_sha256": "914979b2ca880f61cf17cf0686fe67c7a5e9dfffc47e182be02743c3cbbd034c",
            "ct2_cloaked_sha256": "7e48e40ce8f2bf625ea2cee51b8acaf7530f881f6e89270088d0949613883a58",
            "pk_digest": "bfd451dfb35a8e8ba8a4efd7b35ddfc4e55be22b8586dad8ddba1cf5cd402f2e",
            "h1": "592ec83523775d528487c09429270f5ef6539f64734a04f623e4897760e449c0",
            "h2": "3867f337581d0580924ab672bdc28fa08e96e0a33fc1d524f4ac8ecef504b0f3",
            "ss1": "f1457dc7737e33156eccc6f3cd8d06a37cf4b2155de081cba6b5f92b432b0db9",
            "ss2": "7704334e669acfbc84b0157078e0b11b0d3a72b1ab14472e1881307e396aa94f",
            "ss": "2ce8635cf8bbef026c30c5b500c392ab2dab816826d2de0674d4c32cd3b1046a",
            "rej_ss_tamper_ct1": "4d147d688a47ba5032ae019aa28145667b0a0b75bc0efbb6707cee05755bb312",
            "rej_ss_tamper_ct2": "cd5449e8a3fd67d0000e2923a761d9de744f1d49c0b1494aa68684ff140e0473",
        },
    ],
    "OHQC-OML-3": [
        {
            "pk_sha256": "2ae7c37909b15c88b8a45a13dd9d74c28a89e762d48918f2537300592fbba068",
            "pk1_sha256": "e33cb5863a9a3bd8bc5d714dc7a95f035a659c7741ce844e13a6ed859705a580",
            "pk2_sha256": "9aae88ba342546882efadb1a65956bad45e7d247e65132289c74626102315729",
            "ct_sha256": "d032bf280dd7845f3a88f1f8f485052a418b56a66698e55ccef552ab1f59ffaa",
            "ct1_sha256": "781f167eef6ac75e7081c2c2b5688fd7651046fadaebefe73a6cc66817282520",
            "ct2_uncloaked_sha256": "2961142c825656d928aba452086615920755f9c9bd248da064c299c82d954d75",
            "ct2_cloaked_sha256": "b5a2a67f93034d4299d69a341fe98d0cdd95aaede1495d2a47169d10f54408df",
            "pk_digest": "9cf4362ab6f62293cd7bbc798e743ab0cf640c1a6a71abdaeb02b6733b7cc049",
            "h1": "6da060f7b9e0e7427838b9b951273844022098e747ccf5f849d8a2a01446c4e0",
            "h2": "ff12ebad683871cb322e0f69e65ca5275b006bee2315488266752257003ed5c4",
            "ss1": "abb3f1f78024ba0be2ce06b8ffd20a276882a42c505f75a2b150817a258ce614",
            "ss2": "cd8fb73396e3cbc9149c05035784df6767152894e152a169dc22ad95c786200f",
            "ss": "474a4c90dd704b6abb55f8358e655fe2ecdba23f8e9ff069a57544afa1851917",
            "rej_ss_tamper_ct1": "1a7c3bf510df3b9449c66a1ee29c06fdbc597d0b2d19e9ae1ae334210e350a96",
            "rej_ss_tamper_ct2": "f2cf664ee26c0ff6480df95eabca13af2f404a057857eb26b21bcf41772a2f16",
        },
        {
            "pk_sha256": "3ab1dce38e642212215978095ad88387e803dce6b1568c4dae7f9a67cddaa4c9",
            "pk1_sha256": "3f60784c388df7e6a6d4af3a6ffb8718d4270d0687252d217c0a94de088ba348",
            "pk2_sha256": "16336f7889cac93780ab622a7499f4d8a7f6e2abe6189b4f46326f17837070cb",
            "ct_sha256": "ecdfea1f136d6666f87b66012a57ba30f8213102627809cf85ad4b705b15fc1b",
            "ct1_sha256": "390c9cdac8c86e9033b10913796dd6ef275492c0e21a641a54fa78dca0964748",
            "ct2_uncloaked_sha256": "ae13f3eca1df01be1f80ccf576b970d82b826c9e32e6c300cf186dc64820e61a",
            "ct2_cloaked_sha256": "5b91afbb59644f7a5d132d887f0b0b39863e37f77c65f3caac8bf84474bcd8d5",
            "pk_digest": "3dcb8eb3962b162c4ef872a1562110334ff395cfc0ac3645a6e5f41970669f19",
            "h1": "ae07000c59ea4bd2dd0bf4b6cb1efe79a365d5a5e17a995543d1af8b1bf8d503",
            "h2": "cd9d0c504784ff7ef8c053adf312ff4fe97b651dc133bafe55552751c4df33bc",
            "ss1": "8f8fa4db4e94e36683f0d2bda1790a5d6358a6dfabad8f97537f61b4b310d1ed",
            "ss2": "319693914f3be0efbe72b2cbfe00b89f0567be0070bbe2ca375e2339cf483654",
            "ss": "8ebb1c24f9ae20bc631a8c35e74487ebbeb96298cac7d171654264676dd23bf8",
            "rej_ss_tamper_ct1": "2bef071dcd1a2cae18f6b246096755a4d856d22d186d8d755d7dbb88ba612cd3",
            "rej_ss_tamper_ct2": "51a6dbc2a00be0db9d94ff7698e7051212a1b988caab15ae28750b40bb047969",
        },
        {
            "pk_sha256": "912a6d8ceb391726cd34838bfee3c28027e2cd978e4153bf53e8fc3634769572",
            "pk1_sha256": "7104b5d317718e86bd9c41750a942a8e3a87b729f398bd3d8b4969fd608d3baf",
            "pk2_sha256": "eafe17c24a62a0a6e2d14ccbbf6dcbc2e5cb796429b6fc30339501a4644bdd93",
            "ct_sha256": "cb19bf9bfb2e4fc277f43d4e61888fc31ee5ae602b6ce379bae11b1a44389a20",
            "ct1_sha256": "627b2a35c8aa85d2118658845cf593afd44104e7a2eab97be04e0729aa2eda04",
            "ct2_uncloaked_sha256": "65768c1d2843e9a83d4af05f4fd87a510749f4563723530f5349ede565660df3",
            "ct2_cloaked_sha256": "ef8b80e08e482b2dbbcdd2e23eaa60fbe6661623fc42e292275bea55cffa0449",
            "pk_digest": "1a688135a9059620f85838b35a850f624a22f3f04fff7bc34e31ae454b27a0ea",
            "h1": "a1d17dbe21654e2cc8538e319716d4d1826a803ab48e82ccabaa8b68b6a5b85c",
            "h2": "e510c5f9cab665aeb0d6d7551e08b7b5c6e7887c8e2ea4c393bab95e3c53acdb",
            "ss1": "108c5e69cb596e4a759b4ebfa906f4e72a1d258892d14007de78ad3eb1566a8c",
            "ss2": "0fea6905effd61c67fc04123b95dba1a1eb31953075e606fa32134fa5f96ab96",
            "ss": "f5a3c0dea85206adb47ca2d71cec8d55075bcad4f8f06a0e86d047b7948c6e23",
            "rej_ss_tamper_ct1": "805b707a309bb7c43cb0c08ebaf4be87b468511c13eeec20f470ea94dd9d6f05",
            "rej_ss_tamper_ct2": "5bb8ff32ac04481bf99b86166c434a880aa6b026b54cb58e1c19cf797b1603b0",
        },
        {
            "pk_sha256": "116e9be8f635f835e6869cb16d61bc06eafbbcaa3b4edb9a19b20cacd3f6d86e",
            "pk1_sha256": "d6c00c24f9ced3469b81264a5ebd812ad527449b51f1856077efba74624f9695",
            "pk2_sha256": "5f76401ae1a6f91646c4e54c3ca80b4f7cbfb7a8eae155fd32e819c3ba75cefb",
            "ct_sha256": "b5e7747d7b7feb3cbcf103e96d769aa6be7687827dd7893adb27adf6d087985b",
            "ct1_sha256": "0d8e6dbdcd84b26f448704cdb9478a85e05807ce673572e0feb48887eed0e7f6",
            "ct2_uncloaked_sha256": "725304dfedb755b6a7ed8af8521da593aa240ddb8c49b6a5d707949e7cdf4ead",
            "ct2_cloaked_sha256": "b3037ec27032222380b380d45090b9c08d4397c2fc80ddbc01d460d3e8459b49",
            "pk_digest": "77f7984f9f05530e3e332a8df3280ec1fd6ffc6327055a1bb875420a9bbc29ed",
            "h1": "88bc50040e3b5909072c6c778605266ce69f799f2d5af7ff7afda61daa52abf2",
            "h2": "ce744fa22ce38202678e9153a9b14488df75a4c9027b33681802b53523527cb4",
            "ss1": "b066376f9708efbf8bdf39172c3c6006d8ca247348fc0fcde71b86798b1d2e49",
            "ss2": "fc75f347d225c9cee941e7ea5072a2696263f70e3dfa6fc8b213848e99728eb6",
            "ss": "6e78ad1e5ea0c33b39717a88bdada678d028ac3574161310db098e1e1792c24c",
            "rej_ss_tamper_ct1": "d6bb0b0914ad81d10efd7e1d360aebe4f080eb2724950ff5414e84a631dbb810",
            "rej_ss_tamper_ct2": "b1f2fd1f0419c1351cec13846aef272bb47274a3f97c845a2e70ddebe51f9ef7",
        },
        {
            "pk_sha256": "25ee88107d23208f4642c7e8347af9fc11ba3ff5cf6e795662a32899d886b6eb",
            "pk1_sha256": "218f4d8083c68058d96c88aaf984eb8c56c82601592d6b10df03466beab8fb20",
            "pk2_sha256": "abc4c9fe56c09760653a6e4391f0e4a9309256e22cee1a1f255a547beea049fd",
            "ct_sha256": "7eb212436f01e7dbb45cf642815df691dd204500f65d22112fe467717ff6c519",
            "ct1_sha256": "e6ec44f09057138c7b7520f0b0f6adb2ddde1291b648ee98fc720b1550f6d445",
            "ct2_uncloaked_sha256": "646957e9eb3bd2c37a1e6f86df4cf33c24969da7ca874545eb968e5fdc5a49f1",
            "ct2_cloaked_sha256": "5e4997e5f33ec45453f19e755f228ea82bad94066ef77cf374cae1a3d598f11d",
            "pk_digest": "472c28432c7ce65595ce80bcbf272b3233ae87474913965fc6a67d5a466c769e",
            "h1": "b7a7508773a469c393ff6ffd3f73918d2bcdc06cd6c270b34dcd94dc755703bb",
            "h2": "c548be27fb682b161022cc9f3e4798f30548f8805b0b3410c942227adf723be8",
            "ss1": "316323f57211f64f44617771b9eed9f290b704e24470874155fba7b4c0ef1141",
            "ss2": "6afd428b01e612607434e7c9b19fc34da8ac2b1a434b92852226907616d548bb",
            "ss": "494e8349bd54114d8badaa3e42d301e5a2aac21365cac6e7dede5e7e1db290c5",
            "rej_ss_tamper_ct1": "2248666f3f22745dafa3903724598c79ea40fa1d7ca8f9f74d14c657c4aca179",
            "rej_ss_tamper_ct2": "2f64a194ee4726b91675ebf26e8cb793b2acf39d1f27e9caa5a9b13d086fa6eb",
        },
    ],
    "OHQC-OML-5": [
        {
            "pk_sha256": "348479efcd2632c7e72a90f475f238a1b66b57cad882fa8fa2c80d21bf1cc44e",
            "pk1_sha256": "a0d1dffc93a240b1597f8e7d0856c7681e9c83642e9926b0dbdaa98f8eb6f6fd",
            "pk2_sha256": "1f94393966ed6be791746165c349256da144bad70c75bb8dfbcc4801cd1490ba",
            "ct_sha256": "e6e42ece79a2ee6e5b52bc70d368e74c6032664ddf675c50784e68666de7eb1f",
            "ct1_sha256": "209daecd8c374d81af069dc2814de8267de065baf1be8922d756eeab79b654bf",
            "ct2_uncloaked_sha256": "edceda6eb5e9389bff0faa119f5e576a4a8bddcc54201d6f812bdfc5b5000ba2",
            "ct2_cloaked_sha256": "f68af14e99fab556fab149ae750ce63f8709f7d0903b6d1a96d8b54ef10f55c8",
            "pk_digest": "34f35a789d4cc80d3b9077dd2e7afaebecc228b1e8376d33a4a64e50bb3a150b",
            "h1": "8065e37d204db8931ad4973d8c038008adc2cc69832ef66f9997049529fbd915",
            "h2": "9d266db34ce46784477c83398478125707fa82cab11225f4267bc1a2f94f0385",
            "ss1": "7ce1366e6fdc547c9b3f90ecfacbee5640bfd7d093b062d5fb220a89a2d99e87",
            "ss2": "03a89945c8e07ca725532cbed8244aa3d0899f7acbec773ef43ca49938849a36",
            "ss": "06a168f1ad4eda0868208da340066f37f0616c8306eec57c4d4e330b05c0681a",
            "rej_ss_tamper_ct1": "70b396e766d72f4cbf6be9db662e28b7165c91f4bf23a03e3e1ed574807eaa5c",
            "rej_ss_tamper_ct2": "a79a3ea151b03e2b34ee17123b67f6792ecec0cad827f8ba94fd125a0be78c85",
        },
        {
            "pk_sha256": "78788a1aca78209b353677a6cafe564e428dc3c487efc965fedf22918d3501a9",
            "pk1_sha256": "158d4efb84e575bcd955dccc62b4c5188836a9fb544f218e6d41744fc2a8db46",
            "pk2_sha256": "42f320464d3d5252e703b45502e61fe49e68b3016e188415219a0705a39e3bfe",
            "ct_sha256": "b42f48654c470868ac053a8bd21668192dc42d3b4b606a940b65def1a6103975",
            "ct1_sha256": "81726448df18a1198642717abcba957d6567bb7b6ca84b8f93d17b7ffe63e090",
            "ct2_uncloaked_sha256": "c6fca7e1c87ade2efe4408a958d32a6a8dfa1a95d3b39e0ad16a8080d16a4f73",
            "ct2_cloaked_sha256": "aed73991216040fd08a99da7a114a5441149cc82422517c406e0c2b49f4502c6",
            "pk_digest": "8e0da322f6ac39eabf0611d90dec168d2cc6d7be01f0cee492d99a0c0de9fdb2",
            "h1": "34c7c8b0cdce5ebafde5fc4b37cd056aa0cf9436072a0d1ee9eb84f1911de1cb",
            "h2": "84bdd3bd7dfc147b2fa0639e2ee8856f3cea15bc5b590416dd25a3359cdd27de",
            "ss1": "33205741745f9d4f77c58f7cc7784b6f529050f8ffd2574413913c3d7144d0a3",
            "ss2": "406aeab9de6030748fcac8993183c3f5746a2593270164855bed3da05ab48c37",
            "ss": "9784dcac701f0f4903db2bc8eb3a1bd29a4043b61d2521f4b447a6030926d693",
            "rej_ss_tamper_ct1": "7643422a05d84743ab9f20d3fd246e9adcb416b628aebe8981299e14c32917a4",
            "rej_ss_tamper_ct2": "75fb511a22e8d9e2701434b88418623c43b5b44278dce5eb4895f50bf7e9d121",
        },
        {
            "pk_sha256": "dfa66eeb0e2d4ee5e650bb226c485c2d64bfad171616217c73b4e4578f59109e",
            "pk1_sha256": "358f4951efab0aac6752f5cbd73a6b5e826faabb5c22e5b89e9136a8f4f39e22",
            "pk2_sha256": "5e92a601c7844475a26b8ed0a59e73f7975f0d0844802ff07297ce9da3fee7d0",
            "ct_sha256": "be0974ab1d747239ce899aa403d4b033a4b6316957577a327f513576ba3f59ae",
            "ct1_sha256": "3d97406628f5d726ce3547fc8f7d41a99ec6566e6105d7f0902bae1a743789cb",
            "ct2_uncloaked_sha256": "41e069782600e5d2bf263f0ed2c8ba847a6c5a2798ce66ad13a0c0a87d9cd02f",
            "ct2_cloaked_sha256": "122ce895ecfe37dfabc983985a2aaae1165079ecc2e6cd7a761eea94db264984",
            "pk_digest": "11feb0f629056172ab6a130de024fcdea13509db37be13dcddbe67f9cf913de0",
            "h1": "356112768ab31d9310c3c30b47a95227a3e3792ce6a7f6ac764fc2e45321e004",
            "h2": "fb181de4ecd271fcc0f9972c6a6afb5954081e8b6bf9dd6dcae8c8ec21c0bdb7",
            "ss1": "770a166f031fceef7dc95963cd6d8a57d5525a113216e2194967c110e92ec959",
            "ss2": "06cde987e281c53c103eadd8782c7edf06f3430ead9cf9750b9f7f3b91a645ba",
            "ss": "d96639703feac2cdbb1575dc6af0f645a17fb97368ed863bf20ce703cfe18840",
            "rej_ss_tamper_ct1": "d5bafcc3bacdc9671fc93778516155743b090a2949729dbfb5dc039e39b5306b",
            "rej_ss_tamper_ct2": "7d342491014e1e670113940812205e99adb5b48737e72b77e4fedf74cbce3737",
        },
        {
            "pk_sha256": "d7e4bedc8b1316a1b88f3cc6c49f759dd4f340e4aba11383969eb282cd52174d",
            "pk1_sha256": "aa7616b713469a95b7cba5bad942e7d9b72c6e461b8def6fd637d136de15dfff",
            "pk2_sha256": "0d5bfd475d447df3b99f68098dc36d024432776ac6c74be709bd6a4cdc343783",
            "ct_sha256": "41dc007e9c59eab538ffdec8931e10c2beb1878dcc1dfd37171386100aa42f9b",
            "ct1_sha256": "c0021ccf91e8671c5c4b9c6b94ae4579fcd0f1d3ae7af21fcd00d41946707d45",
            "ct2_uncloaked_sha256": "7ad9e00854cf0884807ec937257b2e835a7b35a931febc2ebe73e4bf3d424fa2",
            "ct2_cloaked_sha256": "524cc48e5f20c9948fa0cf40a249f7c734da396c25ffd350c5fcdec32c47e04e",
            "pk_digest": "039ff3f782b8b064b68da50cfd12ecb09350fcf51eb3b43d92fe8a13989d2f48",
            "h1": "ea0dc994787a0e0ceafa87bac430cc4eb66e29731e3b6d2d0507ff2824b6f24d",
            "h2": "b849fd1bf645f0bd5fe508b420828e1c0cd2c251fa1bd55c52d6f26af207bb03",
            "ss1": "49e452ee03e57e6d52139d1f2452e007b0235e3f405d227eaead2b3bfd67950b",
            "ss2": "f93e5edb2769e127a65e68d650e958bf803c57c03a184c83b56d8d355f573c30",
            "ss": "036ea81ac8e5acc06b28d67388121b9bcea28e1e1a51a793275391bd3e5ef8a8",
            "rej_ss_tamper_ct1": "cd9e7af171763b3bcd28a4f5e61aff2367ae76b90f876fe631ca33408cbd66be",
            "rej_ss_tamper_ct2": "998db0d96d07d587fa25e6deeb4bb98eb0a181b9965122b5243c13763cb79ef6",
        },
        {
            "pk_sha256": "b7ea8b8d39d7fb3c435e7e02cb8ef966c03daff9dd2ffd86ba0920b44a27693b",
            "pk1_sha256": "1f770504f4c23813d862556a763aecfb10e01dabbc2b9066c3f3d9a149356a03",
            "pk2_sha256": "03e404e006593a636f250411936d13caf3a983b97216f3a0243c042b4a4d7ecd",
            "ct_sha256": "8962207994c4c8830212eb9e25912f0bb89190c86b6008b6d7a645cec6c08a56",
            "ct1_sha256": "dc9e02825bc07484990799cb195e8c5ba01eeab86ab06e50f9faa71b04e9d945",
            "ct2_uncloaked_sha256": "6d12cd05bbd2d1c2f6421824fde5e737668a109d15af5fe8d931bad762273616",
            "ct2_cloaked_sha256": "2eff06faf54ad5a3be1818d7e1621864f5ec014bc2a05b4978d321afca546e15",
            "pk_digest": "814fef43487a94621dc1c39d949c196e02a7d4598bb53336cc42f05956addbff",
            "h1": "5fbe1af15e817165723b582dc906cac111a3a0a636bdf9c966b84babc59ad845",
            "h2": "9d879c30364ea25520ae3a3fa8fc54ae697df8dbd3f233138debae21baf5c856",
            "ss1": "8ea28a71847aa5679af4d5a1b89933ae21082f017dd06492022e9a3adf838fff",
            "ss2": "e6e91faf895c1ce09c46383997dc937be19496853a196f563b477a1bd11561fd",
            "ss": "4b8a4ba99b1ebb378b0cce26862108f6b40da6cd06dfdc9a3fffbd0869edfab8",
            "rej_ss_tamper_ct1": "2d73b38c320733b7d9dff09c5cd41eab3248bb84396db735e80ddda480c8cda2",
            "rej_ss_tamper_ct2": "a22e508a16a5919e1f4c4cef28c56db422126f3abf658aad7a98c176017d561d",
        },
    ],
}


def main() -> None:
    quick = "--quick" in sys.argv[1:] or "quick" in sys.argv[1:]
    n_vec = 1 if quick else 5

    # Low-level OrigamiPermute512 & OrigamiDerive KAT self-check
    st_in = [0x0123456789ABCDEF ^ ((i * 0x9E3779B97F4A7C15) & MASK64) for i in range(8)]
    st_out = list(st_in)
    origami_permute512(st_out)
    assert st_out[0] == 0x946370D21A938507
    st_back = list(st_out)
    origami_permute512_inv(st_back)
    assert st_back == st_in
    od_kat = origami_derive(b"OHQC-KAT-DOM", bytes(range(32)), bytes(range(100, 116)), 64)
    assert od_kat[:8].hex() == "02eb4a41a831cbbf"

    print("=== 1. Standalone NIST FIPS 203 ML-KEM-{768,1024} Canonical KAT Verification ===")
    print("Suite         Idx   EK_B   CT_B   EK SHA-256 (prefix)    CT SHA-256 (prefix)    Shared Secret (prefix)   Tamper & >=3329")
    print("------------  ---   ----   ----   --------------------   --------------------   ----------------------   ---------------")

    for ml_name in ("ML-KEM-768", "ML-KEM-1024"):
        mp = MLKEM_PARAMS[ml_name]
        for idx in range(n_vec):
            exp_ek, exp_dk, exp_ct, exp_ss, exp_rej = EXPECTED_MLKEM[ml_name][idx]
            seed64 = shake256(f"OHQC-OML-KAT-MLKEM-SEED-{ml_name}-{idx}".encode(), 64)
            m32 = shake256(f"OHQC-OML-KAT-MLKEM-MSG-{ml_name}-{idx}".encode(), 32)

            ek, dk = mlkem_keygen_internal(seed64[:32], seed64[32:], mp)
            ct, ss_enc = mlkem_encaps_internal(ek, m32, mp)
            ss_dec = mlkem_decaps_internal(dk, ct, mp)

            ct_bad = bytearray(ct)
            ct_bad[0] ^= 0x01
            rej_ss = mlkem_decaps_internal(dk, bytes(ct_bad), mp)

            bad_ek = bytearray(ek)
            bad_ek[0] = 0x01
            bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D
            rejected_bad_ek = False
            try:
                mlkem_encaps_internal(bytes(bad_ek), m32, mp)
            except ValueError:
                rejected_bad_ek = True

            assert sha256_hex(ek) == exp_ek and sha256_hex(dk) == exp_dk
            assert sha256_hex(ct) == exp_ct and ss_enc == ss_dec and ss_enc.hex() == exp_ss
            assert rej_ss.hex() == exp_rej and rejected_bad_ek

            print(
                f"{ml_name:12s}   #{idx}   {len(ek):4d}   {len(ct):4d}   {exp_ek[:18]}..   "
                f"{exp_ct[:18]}..   {exp_ss[:20]}..   1/1 rej + badEK"
            )

    print("\n=== 2. Dual-Strand Cloaked OHQC-OML-{1,3,5} Canonical KAT, Tamper & Dual-Canonicality Summary ===")
    print("Suite        Idx   PK_B    CT_B   PK SHA-256 (prefix)   CT SHA-256 (prefix)   Cloaked CT2 (prefix)   Shared Secret (prefix)   Checks")
    print("----------   ---   ----   -----   -------------------   -------------------   --------------------   ----------------------   ------")

    for oml_name in ("OHQC-OML-1", "OHQC-OML-3", "OHQC-OML-5"):
        op = OML_SUITES[oml_name]
        for idx in range(n_vec):
            exp = EXPECTED_OML[oml_name][idx]
            seed96 = shake256(f"OHQC-OML-KAT-SEED-{oml_name}-{idx}".encode(), 96)
            coins = shake256(f"OHQC-OML-KAT-COINS-{oml_name}-{idx}".encode(), op["coins"])

            kp = oml_keygen_derand(seed96, op)
            enc = oml_encaps_derand(kp["pk"], coins, op)
            ss_dec = oml_decaps(kp, enc["ct"], op)

            ct_t1 = bytearray(enc["ct"])
            ct_t1[0] ^= 0x01
            rej_t1 = oml_decaps(kp, bytes(ct_t1), op)

            ct_t2 = bytearray(enc["ct"])
            ct_t2[op["ct1"]] ^= 0x01
            rej_t2 = oml_decaps(kp, bytes(ct_t2), op)

            bad_pk1 = bytearray(kp["pk"])
            bad_pk1[op["pk1"] - 1] ^= 0x80
            rej_pk1 = False
            try:
                oml_encaps_derand(bytes(bad_pk1), coins, op)
            except ValueError:
                rej_pk1 = True

            bad_pk2 = bytearray(kp["pk"])
            bad_pk2[op["pk1"]] = 0x01
            bad_pk2[op["pk1"] + 1] = (bad_pk2[op["pk1"] + 1] & 0xF0) | 0x0D
            rej_pk2 = False
            try:
                oml_encaps_derand(bytes(bad_pk2), coins, op)
            except ValueError:
                rej_pk2 = True

            assert sha256_hex(kp["pk"]) == exp["pk_sha256"]
            assert sha256_hex(kp["pk1"]) == exp["pk1_sha256"]
            assert sha256_hex(kp["pk2"]) == exp["pk2_sha256"]
            assert sha256_hex(enc["ct"]) == exp["ct_sha256"]
            assert sha256_hex(enc["ct1"]) == exp["ct1_sha256"]
            assert sha256_hex(enc["ct2_uncloaked"]) == exp["ct2_uncloaked_sha256"]
            assert sha256_hex(enc["ct2_cloaked"]) == exp["ct2_cloaked_sha256"]
            assert enc["pk_digest"].hex() == exp["pk_digest"]
            assert enc["h1"].hex() == exp["h1"]
            assert enc["h2"].hex() == exp["h2"]
            assert enc["ss1"].hex() == exp["ss1"]
            assert enc["ss2"].hex() == exp["ss2"]
            assert enc["ss"].hex() == exp["ss"] and ss_dec == enc["ss"]
            assert rej_t1.hex() == exp["rej_ss_tamper_ct1"]
            assert rej_t2.hex() == exp["rej_ss_tamper_ct2"]
            assert rej_pk1 and rej_pk2

            print(
                f"{oml_name:10s}    #{idx}   {len(kp['pk']):4d}   {len(enc['ct']):5d}   {exp['pk_sha256'][:17]}..   "
                f"{exp['ct_sha256'][:17]}..   {exp['ct2_cloaked_sha256'][:18]}..   {exp['ss'][:20]}..   2/2+2pk"
            )

    # Invoke Go test cross-check whenever ohqc_oml.go is present in module root
    if (ROOT / "ohqc_oml.go").exists() and (ROOT / "go.mod").exists():
        has_arch = (ROOT / "ohqc_oml_amd64.go").exists() or (ROOT / "ohqc_oml_arm64.go").exists()
        cmd = ["go", "test"]
        if not has_arch:
            cmd += ["-tags", "purego"]
        if not quick:
            cmd += ["-count=1"]
        cmd += ["-run", "TestCanonicalKAT", "."]
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout + proc.stderr)
            raise SystemExit(f"go test -run TestCanonicalKAT failed ({proc.returncode})")
        print("\n  Go module TestCanonicalKAT cross-check : PASS (go test -run TestCanonicalKAT)")
    else:
        print("\n  Go module TestCanonicalKAT cross-check : DEFERRED (ohqc_oml.go not present)")

    print("\nALL CANONICAL ML-KEM AND OHQC-OML KAT VECTORS AND IMPLICIT-REJECTION INVARIANTS VERIFIED.")


if __name__ == "__main__":
    main()
