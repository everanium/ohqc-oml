#!/usr/bin/env python3
"""Independent Self-Contained Pure-Python Canonical KAT, Dual Canonicality, and
Implicit-Rejection Verifier for OHQC-OML-{1,3,5} and NIST FIPS 203 ML-KEM-{768,1024}.

Independently implements from specification first principles (zero external
library imports beyond the Python standard library):
  1. OrigamiPermute512 / Inv, OrigamiDerive, OrigamiAONT / Inv, OrigamiAcc,
     320-bit fixed-point Robert Floyd fixed-weight sampling, GF(2)[X]/(X^n - 1)
     cyclic multiplication, Soft-Margin GMD-RS o Dup_m-RM(1, 7) codecs over
     GF(2^8) (0x11B, alpha = 0x03) under OHQC-M weights (73/76, 109/116,
     141/152), and OHQC-{1,3,5} KeyGenDerand / EncapsDerand / Decaps.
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
        "omega": 73, "omega_r": 76, "omega_e": 76, "n1": 46, "k": 16, "delta": 15,
        "m_dup": 3, "v_words": 276, "v_bytes": 2208, "pk_bytes": 2241, "ct_bytes": 4433,
        "coins_bytes": 32,
    },
    "OHQC-3": {
        "name": "OHQC-3", "n": 35851, "w": 561, "top_mask": 0x7FF, "u_bytes": 4482,
        "omega": 109, "omega_r": 116, "omega_e": 116, "n1": 56, "k": 24, "delta": 16,
        "m_dup": 5, "v_words": 560, "v_bytes": 4480, "pk_bytes": 4514, "ct_bytes": 8978,
        "coins_bytes": 40,
    },
    "OHQC-5": {
        "name": "OHQC-5", "n": 57637, "w": 901, "top_mask": 0x1FFFFFFFFF, "u_bytes": 7205,
        "omega": 141, "omega_r": 152, "omega_e": 152, "n1": 90, "k": 32, "delta": 29,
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


def batcher_sort_u32(a: list[int]) -> None:
    n = len(a)
    if n <= 1:
        return
    top = 1
    while top < n:
        top <<= 1
    top >>= 1
    p = top
    while p > 0:
        q = top
        r = 0
        d = p
        while True:
            for i in range(n - d):
                if (i & p) == r and a[i] > a[i + d]:
                    a[i], a[i + d] = a[i + d], a[i]
            if q == p:
                break
            d = q - p
            q >>= 1
            r = p
        p >>= 1


def sample_fixed_weight_ct(domain_tag: bytes, seed: bytes, context: bytes, n: int, omega: int, w_count: int) -> list[int]:
    stream = origami_derive(domain_tag, seed, context, 40 * omega)
    pos = [0] * omega
    for k in range(omega):
        m = n - omega + k
        w0, w1, w2, w3, w4 = struct.unpack_from("<5Q", stream, k * 40)
        u320 = w0 | (w1 << 64) | (w2 << 128) | (w3 << 192) | (w4 << 256)
        r = (u320 * (m + 1)) >> 320
        pos[k] = m if r in pos[:k] else r
    batcher_sort_u32(pos)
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


def fht128_decode_ct(words: list[int], n1: int, m_dup: int) -> tuple[bytes, list[int]]:
    rx = bytearray(n1)
    margins = [0] * n1
    w_off = 0
    for sym in range(n1):
        lo0, hi0 = (words[w_off], words[w_off + 1]) if m_dup > 0 else (0, 0)
        y0 = lo0 & 1
        p_syn = (
            1
            | (lo0 & 6)
            | ((lo0 >> 1) & 8)
            | ((lo0 >> 4) & 16)
            | ((lo0 >> 11) & 32)
            | ((lo0 >> 26) & 64)
            | ((hi0 & 1) << 7)
        )
        tie_mask = p_syn ^ (0xFF if y0 else 0x00)

        h = [0] * 128
        for _ in range(m_dup):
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

        best1 = 0
        best2 = 0
        for u in range(128):
            val = h[u]
            av = -val if val < 0 else val
            neg_bit = 1 if (val - y0) < 0 else 0
            score = ((av << 8) | ((0x7F ^ u) << 1) | neg_bit) ^ tie_mask
            if score > best1:
                best2 = best1
                best1 = score
            elif score > best2:
                best2 = score
        raw_win = best1 ^ tie_mask
        rx[sym] = ((~raw_win >> 1) & 0x7F) | ((raw_win & 1) << 7)
        margins[sym] = (best1 >> 8) - (best2 >> 8)
    return bytes(rx), margins


def gmd_rs_decode_ct(rx: bytes, margins: list[int], words: list[int], p: dict) -> tuple[bytes, bool]:
    n1, k, delta, m_dup = p["n1"], p["k"], p["delta"], p["m_dup"]
    two_d = 2 * delta
    order = [(margins[u] << 16) | (u << 8) | GF_EXP[u] for u in range(n1)]
    batcher_sort_u32(order)

    syn = [0] * two_d
    for j in range(two_d):
        aj = GF_EXP[(j + 1) % 255]
        acc = 0
        for u in range(n1 - 1, -1, -1):
            acc = gf_mul(acc, aj) ^ rx[u]
        syn[j] = acc

    gamma = [1] + [0] * two_d
    best_dist = 0xFFFFFFFF
    best_msg = b"\x00" * k
    any_ok = False

    for s in range(0, two_d + 1, 2):
        if s >= 2:
            x0 = order[s - 2] & 0xFF
            x1 = order[s - 1] & 0xFF
            for i in range(s - 1, 0, -1):
                gamma[i] ^= gf_mul(gamma[i - 1], x0)
            for i in range(s, 0, -1):
                gamma[i] ^= gf_mul(gamma[i - 1], x1)

        xi = [0] * two_d
        for j in range(two_d):
            acc = 0
            for t in range(min(s, j) + 1):
                acc ^= gf_mul(gamma[t], syn[j - t])
            xi[j] = acc

        rem = two_d - s
        c_poly = [1] + [0] * two_d
        b_poly = [1] + [0] * two_d
        l_err = 0
        b_val = 1
        for n_step in range(rem):
            d = xi[s + n_step]
            for i in range(1, l_err + 1):
                d ^= gf_mul(c_poly[i], xi[s + n_step - i])
            t_poly = list(c_poly)
            coef = gf_mul(d, GF_INV[b_val])
            b_poly = [0] + b_poly[:-1]
            if d != 0:
                for i in range(rem + 1):
                    c_poly[i] ^= gf_mul(coef, b_poly[i])
                if 2 * l_err <= n_step:
                    b_poly, l_err, b_val = t_poly, n_step + 1 - l_err, d

        psi = [0] * (two_d + 1)
        for i in range(s + 1):
            gi = gamma[i]
            for j in range(rem + 1):
                psi[i + j] ^= gf_mul(gi, c_poly[j])
        total_deg = s + l_err

        omega = [0] * two_d
        for j in range(min(two_d, total_deg)):
            acc = 0
            for t in range(j + 1):
                acc ^= gf_mul(psi[t], syn[j - t])
            omega[j] = acc

        corr = bytearray(rx)
        roots_found = 0
        den_zero = False
        for u in range(n1):
            x_inv = GF_EXP[(255 - (u % 255)) % 255]
            eval_c = 0
            for i in range(two_d, -1, -1):
                eval_c = gf_mul(eval_c, x_inv) ^ psi[i]
            is_root = eval_c == 0
            if is_root:
                roots_found += 1
            num = 0
            for j in range(two_d - 1, -1, -1):
                num = gf_mul(num, x_inv) ^ omega[j]
            x_inv_sq = gf_mul(x_inv, x_inv)
            den, x_pow = 0, 1
            for i in range(1, two_d, 2):
                den ^= gf_mul(psi[i], x_pow)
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

        trial_ok = (2 * l_err <= rem) and (roots_found == total_deg) and (not den_zero) and (syn_re == 0)
        if trial_ok:
            mp_cand = bytes(corr[n1 - k : n1])
            cw_cand = rs_encode(mp_cand, n1, k, delta)
            dist = 0
            w_off = 0
            for sym in cw_cand:
                rm0, rm1 = RM_CODEWORDS[sym]
                for _ in range(m_dup):
                    dist += (words[w_off] ^ rm0).bit_count() + (words[w_off + 1] ^ rm1).bit_count()
                    w_off += 2
            if dist < best_dist:
                best_dist = dist
                best_msg = mp_cand
            any_ok = True

    return best_msg, any_ok


def decode_rs_rm_ct(words: list[int], p: dict) -> tuple[bytes, bool]:
    rx, margins = fht128_decode_ct(words, p["n1"], p["m_dup"])
    return gmd_rs_decode_ct(rx, margins, words, p)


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
            "pk_sha256": "faba18804afb02ff753b28c6f7c0c32acb44cd18f190ab810c165fd5376e575e",
            "pk1_sha256": "76d32b5c931b51cea81f510e1a73b41d2a9e562997045ba76a803b79b18e3f12",
            "pk2_sha256": "428ae83b6756a6fc772884e5cbe1d33777a282cce2ef0a499ed462a48c1f8a09",
            "ct_sha256": "4c97bfc528d17a75082a85546587662d7d1fe3d49f9b5d33d8e0cc1716e33c78",
            "ct1_sha256": "ec369655edc10c633b0e85d06d27cabc80a5b059ddc432ad311985db8b15b628",
            "ct2_uncloaked_sha256": "c4af3cadf8922fa07a6089c34339d2c63cf4515458051e7575dd3144befd5fdf",
            "ct2_cloaked_sha256": "5d387c8f653c2e73b80e31eb0bba28d48b3b42d5ed4d2c4c84a28a0bbfdab1b6",
            "pk_digest": "abf90a2f2557eb9db7b0f951280d6efc692e7c17053e810430799e77a5cdc06c",
            "h1": "4d1e1efa707fc37737f408a0110e0f7f580adfb2c2a3bbd35c99171a1f4b72f2",
            "h2": "caad5d00f7233528a502fdf7f29d826aab4b17ecf733e9ace6792842582e0d56",
            "ss1": "1d140eb8bb64305af56af3c4303bdbcdaacb2da7e99433e3550eec092bd066d9",
            "ss2": "ac66375aa3f3640b4569af9288d367d8ef77574ea3b6029bb62a05825ae5d831",
            "ss": "915cf82338fc62ced9500bd6c890c4f207a20131e579cefce3db6ab3a5fa8aaf",
            "rej_ss_tamper_ct1": "7dbc4a58dfda7e775575f29465276e2c53d71b7e32d73028de79d3e55b2a9a5f",
            "rej_ss_tamper_ct2": "84b030f4201281478d92b0a3e667c2b1c89040b6f4068036b386190149ef0476",
        },
        {
            "pk_sha256": "08eab2296ba9ca43985f6c610f3093bb22840a98660a29dc97179641827c4b7d",
            "pk1_sha256": "90c1fe7cad8d9956ad84c5db2d43869e4034315cbe00eef4bc3f578f854e1716",
            "pk2_sha256": "e6d561c11d27683d108d33781b12d6635fdf8ed0d438a208e4d24b403f2b9738",
            "ct_sha256": "1ff7bcce02879b1512dc990c2de9243a683b86ddc59ed287aab1155fbdb4a353",
            "ct1_sha256": "94cc2bc0a49fc7fec2399cd563a987d809cfd92736e8efa598bfc6d0e7782717",
            "ct2_uncloaked_sha256": "2f51b0b33e8a5311a0c62b32982509613b48d542ddbefa20859ca5b9e494f195",
            "ct2_cloaked_sha256": "437e32a82bb8e4957fab4cd2663e35c423ec6adc151c648db31b2d4a5fcd5483",
            "pk_digest": "19b3232ce746107823db547ec08810d275ce62d9d0cbd1e77cd270d955d12397",
            "h1": "84a37145bea505ae8c2c6cd756f69b8532f80dd6b7bc3d6ee21a7a221cd3f082",
            "h2": "e4ae6512454cc63c756e4b8e7584a2a39f3af1dc27c61b3847243d2057a97339",
            "ss1": "5a1804e92c3006aac048b0e35ee1557fc043eb515edff540cdbcceabcd699856",
            "ss2": "8a8e815c2b0ddf093a2a1f96859f0ef38958507011228e9162f9bb6620c0471f",
            "ss": "67a6d60e07729d934c206e618196b9be807f1fc9b8bafea557c00c03a81314e0",
            "rej_ss_tamper_ct1": "ffcf813b6836890ee0b7ff4dbc7bc28977b6f49c3ca7a63ede452013b02d30be",
            "rej_ss_tamper_ct2": "b4f8df06f9ef82faec6e3f95d736358aed4693eb16d9379cd9427896f61f874d",
        },
        {
            "pk_sha256": "ca8dbdb580070c753777d59168f1f4142e91beec875fa27214ff82355619c100",
            "pk1_sha256": "b9e2f854aabab79115746247634ea4497d6cfdb092c1647f9a3a72e2b6ea0f15",
            "pk2_sha256": "dd18d82d0cc5fea9f43ffbf2eaa2679794a662238df5c9eda00c3dc0d7dc3341",
            "ct_sha256": "0fc5358f0abf494ae3a17dd52ec3eebf7a687568048f6522baaf35b48e1cfcf6",
            "ct1_sha256": "bd6f8ed0ac1f73f6c792500dfc547a397bba1f9b1a47bf4d62bda12680436652",
            "ct2_uncloaked_sha256": "1c439eac2d15e7d842e608475ff0c5fec065bfe155a232a85d4a51d70d883a99",
            "ct2_cloaked_sha256": "144598b3203e5933477e75f2f220c9c268e62a6eeaafe48ca985bd54089ac4b2",
            "pk_digest": "1cd9d31109cafa55f9196ae87dac771178daa26db9e7ccf35ee190c0872485d4",
            "h1": "5479ed0740db5ddced866d537ce603620aa70b7b62026b4e0a8833942b08a01d",
            "h2": "5ccdb9adb79f2531d78a6cd986c151b9f52ab995ed6b7332a72f249409382906",
            "ss1": "7ade5f8f98a7a3624e65386c166770ac418b706e3eaf8795dffbaab0bf0152ce",
            "ss2": "d1f86dec75fc83d42f3d3e5503b1b485b4547f16633c5850ac79b9e7607abc9a",
            "ss": "2f798950702c24ff6f813a59a6a6ae4e8054b12289b0473e6182d7f6dc482230",
            "rej_ss_tamper_ct1": "e1f63a1b80754f9a1124f7cd79cec4e863de6096c37603d3fbe4f3d97e6394f4",
            "rej_ss_tamper_ct2": "a7f71648f4bb100556b0a35dc7e57d263254330ec1065449a1037176cf526872",
        },
        {
            "pk_sha256": "d87f54237276d022e9303331817bf6fad078b27edfd1de9170cf363a0df3843f",
            "pk1_sha256": "4f83d0599999dae3ba23e08679219149a89fd4b43b1f6d1ae586f587d711135f",
            "pk2_sha256": "11294d8fcd16b9244bdc504c908c9f03e73f9b16091dc1f1eb1c5b7c9ffcfd4d",
            "ct_sha256": "331c00260e085b5e6a5502b668b97bd61e1489b42eab9f41ab27ee63d626ce10",
            "ct1_sha256": "f01a66e61126a588b09107f8fcb4f6403c7fc83c0e87613fd394e5a52b6ee71e",
            "ct2_uncloaked_sha256": "86d320eb789fbcc6ecb461836b5cd1be61e2bc7b29d683b39018065e93c43819",
            "ct2_cloaked_sha256": "68e1844a56e8ef327d3a467833bbb24fda158b8995fd173dfa4d4e11b5cb1246",
            "pk_digest": "41aa1cbd3ca91630e78dd2745efad2cb36ab1c28b23cb86143a41db9bb0ccbe9",
            "h1": "ef31982f274d7e1dc1216dfcd2cff9666430a45989b4118730b61b53a417e43d",
            "h2": "278fbb79a5bf1920a78da45d85c547959df805a39293a8509599a83c2480ba56",
            "ss1": "2985e61864be93c450ee3a11b12eee6b217c190c8ce5882ab760fa12fcc88a82",
            "ss2": "d4575789b1e32c59d6482a8b315c39077fb58c82f34b07a9b0177c869d6417bb",
            "ss": "aac9b7e4c8e1a9b22c385eed5231d3df5a17283b8db71b795da9a5240219a1f3",
            "rej_ss_tamper_ct1": "9bf8d34f719f4db117bbde14b76c9ae3737d8a1bd41dc7a12cdc40e64316649a",
            "rej_ss_tamper_ct2": "3683b48c9d9b8524ec81a0a78a07d21906b5322c088197d25eb1abe261b55534",
        },
        {
            "pk_sha256": "0ffd9083974a45c183b34474782af8fc66601e6f7457d58d29ec3068fc52349e",
            "pk1_sha256": "7b75fd9ae1c3a290417badd1f0c36b0ecbb28c9570d65bcc38d7b5cf67443ef0",
            "pk2_sha256": "a004d2e789f7b483379a4a6cc5c1c2acd6cc1004bac6fc0e83921fb34d966843",
            "ct_sha256": "71de96c9073da47917f5143b4c8135ea2fbb90e1c73d395eb74cbae667df5859",
            "ct1_sha256": "c749ae80865650dd4efcbc592f7ea5b7ebc05c6e8c3fa1e7b9d7eb60a64d1406",
            "ct2_uncloaked_sha256": "914979b2ca880f61cf17cf0686fe67c7a5e9dfffc47e182be02743c3cbbd034c",
            "ct2_cloaked_sha256": "76ef4ce3afd5d9c8b448c4289199cc4d9bb6f374aa26b7a2395bc42dae5a88af",
            "pk_digest": "831cf46f8eaeab4ef014b68bcfa103a19df241663a31a49f7e7159a695bd8eaf",
            "h1": "e189de751e16717b2f2bddb8a029e67884d1b1f0c84775d74333a861dd272285",
            "h2": "20383768ac9a61380aca7589327dbebd38d4be437fd79d2a47ddd62ef1ec0672",
            "ss1": "b5813fa7dd182e67be582d14954373d93c2b2c624c569247662608d800c691eb",
            "ss2": "7704334e669acfbc84b0157078e0b11b0d3a72b1ab14472e1881307e396aa94f",
            "ss": "e94201d7713145cfd38480f9267fa426f799e1c95f5d6d40eec94025aa853c2b",
            "rej_ss_tamper_ct1": "36f03ae9a7d17322a30d5b555c285c6db07cb6aa1bd127be6927b2351ea95d0d",
            "rej_ss_tamper_ct2": "e84d120b24bec87137991a3ddbc714d9cdd6097ea5b5029b995666ae4ce7ed70",
        },
    ],
    "OHQC-OML-3": [
        {
            "pk_sha256": "7c1730b4968ca1a234c64f6edd5660ddb7a94a20abbf26cf8fb7b627212deac1",
            "pk1_sha256": "a45c7f392d5457721ccc03e659b395152cfb2fbf51f298bfb10b297593add206",
            "pk2_sha256": "9aae88ba342546882efadb1a65956bad45e7d247e65132289c74626102315729",
            "ct_sha256": "6d96e06950aa2a4181b26b6c40aca059d70a1e82e3e99fdaccd95f8be375c683",
            "ct1_sha256": "2d62038b547409170f3d0c2f2787f0534f8b277152eb2056e7a07033dc8ff96e",
            "ct2_uncloaked_sha256": "2961142c825656d928aba452086615920755f9c9bd248da064c299c82d954d75",
            "ct2_cloaked_sha256": "f62fcfa329eecbdecb6ac3e5af1e5d6c8ca432d0b65eaf25eefce4bfe3f6c6eb",
            "pk_digest": "a19710e5e4294efd5aae093ad0ea658cac4f8d684f8670e9db365671f8cb70d6",
            "h1": "9ff13cfb8d37bbc1d2caa09eb00c407f1482fbf3beea135aa59de601ad1ba3c4",
            "h2": "f695632ac7c81aabd6182f88fd59c232119e8c5662a904fb36133e243005746f",
            "ss1": "4b5925b7cfc46ad4c1ca43f7492797c794793078418b6a75eb82ca7eeeb8b421",
            "ss2": "cd8fb73396e3cbc9149c05035784df6767152894e152a169dc22ad95c786200f",
            "ss": "482f8aeefc926fc318ad334625a53c40b49e32264b3599c790258a7d0a7a0e8f",
            "rej_ss_tamper_ct1": "12bacc4b96b00a78f778cfc7253101505458ca2d4f3003aa4d172ecff048b64a",
            "rej_ss_tamper_ct2": "cbad18880198de641c9dd133a00dac68a6193b22b5dbec8c00221cfccd5e86e9",
        },
        {
            "pk_sha256": "c947e00065f25bc3b09fa442ff8bafa67414c28a5817aa6892f136a330050369",
            "pk1_sha256": "9523e9df39baec79e0aa9c5a954e7860e11182341a1fccaf66e18ae755cdd003",
            "pk2_sha256": "16336f7889cac93780ab622a7499f4d8a7f6e2abe6189b4f46326f17837070cb",
            "ct_sha256": "f03215a9620737fb87dc4f2ad250491b1bb20ff82543b2694251cfa9da1e57db",
            "ct1_sha256": "0907ac856da0f03b0d060dd385e30bc04220687407c349e67259576de8a8af32",
            "ct2_uncloaked_sha256": "ae13f3eca1df01be1f80ccf576b970d82b826c9e32e6c300cf186dc64820e61a",
            "ct2_cloaked_sha256": "348675e86100943eca3bbd8cea9b335d5042cc9dd40545e097a0bea696508639",
            "pk_digest": "81144db380a97829358e6dd3a0ff4f1aa90409f2e88e46fc3a7ff327d45f6dcd",
            "h1": "75d89d6cb227279cfb83ebdbb7f2a5caed26efcb0917522402b20283b9a007c2",
            "h2": "6ac9dd0bbfffbc589b39cccc819b83c5bb127c011644e5804f58c60605b9bcbd",
            "ss1": "11ba39619f363ec6bfaf4ef7854c1a2b844bdc8ebf79e3a53634abfed4a6d95d",
            "ss2": "319693914f3be0efbe72b2cbfe00b89f0567be0070bbe2ca375e2339cf483654",
            "ss": "631322792e297473aebcb0a0122182db3ef9cab4f4af0b9753053afd4886035b",
            "rej_ss_tamper_ct1": "bc7dbb4bbb5f7d301422582901381d806b53b1fe6e7d31cbdc5fe30b0a2dcd39",
            "rej_ss_tamper_ct2": "c396ac4b410ddf887dd4e242a22567bc8fe6c9f7c882a7e9b3f9e9382385a185",
        },
        {
            "pk_sha256": "d5d30c99a1d475514c8560fcaa21fa69e6f25ce011bed4e7f6ce7edd904a8d0e",
            "pk1_sha256": "a12a97cfac30af7c1fc59c87df49ca8c0e03c0c91864bd20aabf3f6b29e6e9fe",
            "pk2_sha256": "eafe17c24a62a0a6e2d14ccbbf6dcbc2e5cb796429b6fc30339501a4644bdd93",
            "ct_sha256": "918c53df2a363d2ac959b327f68eb785d49497f8eb1902b81ecdd41fb9e181a6",
            "ct1_sha256": "2ddb137c12ad79372eb5567c836a459b7953b34cd7f17e2cd4013b8cafdeb621",
            "ct2_uncloaked_sha256": "65768c1d2843e9a83d4af05f4fd87a510749f4563723530f5349ede565660df3",
            "ct2_cloaked_sha256": "579e2305c048431f47e8743835e9df0d3c073ad19941c0daecff666c9a6e05bc",
            "pk_digest": "06f0cf9a6a408ae0e6f0a0b633ecb02cb91d59f5629b476fab814f46b5160e5a",
            "h1": "ac41f1e145aaccec53cbf47440f10e71b3d15e1f4624c457c7e8c6c62adaac8e",
            "h2": "81efbac3e7979e3335cd346149fe687e1d585512b2de68da56a2e9cd3bb2cf5e",
            "ss1": "ad71b950a082b24bb03625832d3026696890ddf05d9d8209e8277b230c5b51b8",
            "ss2": "0fea6905effd61c67fc04123b95dba1a1eb31953075e606fa32134fa5f96ab96",
            "ss": "b07393de3dc82f0b765d2ad238eeeb5318336f7401490347f797373ec8337a93",
            "rej_ss_tamper_ct1": "040fa54ca1c3d465beac1290dee27857f45bc4c04f6d1d856c881421dce459e1",
            "rej_ss_tamper_ct2": "7f64235b15c1eefc88d82d578ae17389ecb1c49da894977f30444090c94118a6",
        },
        {
            "pk_sha256": "0abfdf1681ae33402ac54ef8b0e034f915aec0407534a19152500bb6a5994c1a",
            "pk1_sha256": "a042a3ecc775dd4827650b89a7162076e5eeb13cfabff302ff1ef956977051f3",
            "pk2_sha256": "5f76401ae1a6f91646c4e54c3ca80b4f7cbfb7a8eae155fd32e819c3ba75cefb",
            "ct_sha256": "8359f65f383b29246c308690375bcd7c8132d4de9bb056e9f36d247ee2341a42",
            "ct1_sha256": "2d754a68fccf84710235fb7084668d3d6729990361a06fe60b560aafe31756eb",
            "ct2_uncloaked_sha256": "725304dfedb755b6a7ed8af8521da593aa240ddb8c49b6a5d707949e7cdf4ead",
            "ct2_cloaked_sha256": "e1d714aeda1c2355ebd76377210a0cad125ced5f3a118260547447ca0ccded12",
            "pk_digest": "5cf339f4ed9c18cdd6a09e4ad2613eb5c5d1eb92c24009f8b4c3ee314ead7b97",
            "h1": "4873c1cb59244f8335a857fae0b9513baade5721907f36cc8b3cb9ebf1e3072a",
            "h2": "47fc04b6ed4614df261e0b43b767067ca904597e7fc484a46d952526f4a55484",
            "ss1": "87bab0c7deca74237929b40ce675507796955f8ce320fe9bac8c71534e8d0acc",
            "ss2": "fc75f347d225c9cee941e7ea5072a2696263f70e3dfa6fc8b213848e99728eb6",
            "ss": "7cfead7fbf346734507d00751d8e5097b4041b4a795cae59bea4ea91633e70bf",
            "rej_ss_tamper_ct1": "85a1c3cc3006df04aa8612ea88a21f0634f73104de2f1e36ee6639ee31874401",
            "rej_ss_tamper_ct2": "49eeabd715a6868c500eb44c852beedbe3b5c10d1458ae4ecd9a339076b96202",
        },
        {
            "pk_sha256": "007eb7fa223b2a0d8a50ef04da3dbd500edf5a6a038e78152c072380862d8386",
            "pk1_sha256": "e4111879b5cb0ba3a6a4561b4c143b1a33d253fe5e2de1391ba83fbcce91cec5",
            "pk2_sha256": "abc4c9fe56c09760653a6e4391f0e4a9309256e22cee1a1f255a547beea049fd",
            "ct_sha256": "1e0fe788c85889ed482fc62bd85c2a84935d20ce971378802961f563f09765b3",
            "ct1_sha256": "3c0f10d95125464fd84bbe0f2b87a090d08aca6eb86a1cb1bf4bbb4d2837b9fc",
            "ct2_uncloaked_sha256": "646957e9eb3bd2c37a1e6f86df4cf33c24969da7ca874545eb968e5fdc5a49f1",
            "ct2_cloaked_sha256": "cefa61c45915f748de3b8131a62c8f7a7d7546ad02bc74320a07be294b907639",
            "pk_digest": "9b4c587719f4c56de3d2a7d7617fc38d6ee82d3b427a8d615fee8f1c9cefed0c",
            "h1": "5258383796de7fc38a547ab8b5144c1e981830151eeb6aa7188d3fe2d7858353",
            "h2": "38ccf3a741ca9b07bb0fb316e44547398f72ba2664fe8ceaaf57bfc3d8db3c99",
            "ss1": "70192b1063780d4620d72c956cf5ca7685dcb3c3c0ba3b67aee92ebc5a1a1667",
            "ss2": "6afd428b01e612607434e7c9b19fc34da8ac2b1a434b92852226907616d548bb",
            "ss": "184aa0adfc82cb2b8c4df48e063d5577adc593ec4270c858b93af817d3a0d138",
            "rej_ss_tamper_ct1": "8e0e210a0e097ba7650b640455fe1cfd34513f6da15e865fb56e400496e32b6f",
            "rej_ss_tamper_ct2": "d9e491dc08ccc4c78435efcc7ef0bee68a4ea5b2fc2fe7a1d6c00f6f91a66b43",
        },
    ],
    "OHQC-OML-5": [
        {
            "pk_sha256": "bce5a4ef4cc703d64ffafc77c449dbfbce02c907de0717fbfe8657aa01142b85",
            "pk1_sha256": "310390704884ad022aa3fd88b15edd2e9fdce174dd69c231a235ac7531aea374",
            "pk2_sha256": "1f94393966ed6be791746165c349256da144bad70c75bb8dfbcc4801cd1490ba",
            "ct_sha256": "cbb1cc9cad5960e7ae0b5275966141b5e09c5a45c610e5ed2deeb233705db582",
            "ct1_sha256": "88c6071f87de6685bc92d00a9682e0e239460dd9287b5297893bbff9f25bdb42",
            "ct2_uncloaked_sha256": "edceda6eb5e9389bff0faa119f5e576a4a8bddcc54201d6f812bdfc5b5000ba2",
            "ct2_cloaked_sha256": "e2768e4af30c0f90954543cb47018fc3fa2d8b5a7888664b11e7ef2f3d7bee57",
            "pk_digest": "052244b3dcc8dca84c051b16b6e31e0497c5383d9622c730c207600aac60b809",
            "h1": "1ef548f54926dfe6624debeefb4cc82d32d458745635449465bf06457dd7bfc1",
            "h2": "ce20c8d856fc0af5f6f0e2ab1d1ef7c791965a3b9704a738a353490c0aaa7339",
            "ss1": "c91d60bbf9535fb431089ac8563edee3cae7d64ffbc2827dd5a29b422c5926e0",
            "ss2": "03a89945c8e07ca725532cbed8244aa3d0899f7acbec773ef43ca49938849a36",
            "ss": "2cece6eb9304aa5651038d95fe6a89fad9f08214fc08aa5ccee9a23c38344788",
            "rej_ss_tamper_ct1": "ede3e40883431aef9ba6ac805984c56b336ef4e2bfd29e37f4abf0888ff8a6aa",
            "rej_ss_tamper_ct2": "2720496a41c48b9f19d81ea00417440a5e4a900932e04a9e214c26ae33229e82",
        },
        {
            "pk_sha256": "a656de2c6d06cb90cb7c409d72686f567228e0a6b93cd60e2a6d161fc5f12fe8",
            "pk1_sha256": "91d66957dd8522f67fb58a0a9666051786d4cc8c8625f491007111df0e99264b",
            "pk2_sha256": "42f320464d3d5252e703b45502e61fe49e68b3016e188415219a0705a39e3bfe",
            "ct_sha256": "0e6df59a92b50620ace3d4b8eec56f8d5450369fcfc2cd2baa77800bb173e67b",
            "ct1_sha256": "f125f77ea311551a9361ef773f52a271a5840976389bac4c2b9e8fecea6638ab",
            "ct2_uncloaked_sha256": "c6fca7e1c87ade2efe4408a958d32a6a8dfa1a95d3b39e0ad16a8080d16a4f73",
            "ct2_cloaked_sha256": "991c86d23719ce720801842b4bd02b1acea4e55d7cf3379b586c08be80fbb241",
            "pk_digest": "133db0b60a771ab727333b6bc1e614be53fba6a4b05e9d7bb9b9635ed9aa1256",
            "h1": "9e4ac78094e44102dc6c94ee62e5b92783384abeda49219adfc84ce38812ebe0",
            "h2": "fcdbaf02a9eb602379216a55e749547ee9bec215d11d951ee137638a114ef9bb",
            "ss1": "93d20cf087dacfe5b610a66fffa1b9eb93b382fadfb7fd8f9ed7b1d9a055c599",
            "ss2": "406aeab9de6030748fcac8993183c3f5746a2593270164855bed3da05ab48c37",
            "ss": "0de6eef4ff652d3780bb9a01b045dc7ca0e7ea89c16729e42bb1d66242b34447",
            "rej_ss_tamper_ct1": "787e293f2bbd61d5af76bc0b53e5447ff3b0b4b69be88ba717cc54f99cdb3cb2",
            "rej_ss_tamper_ct2": "e0daa5d0b33345946b6df122ead7c462b9f26f72a305ec7be958fd3e06c038fa",
        },
        {
            "pk_sha256": "a709195d1e0605721e0d9760bef4abfeb5df58381ff420b029800bbd4f225d3d",
            "pk1_sha256": "2344279f94bf3c809d8a454d982bbc26d473cc7e0853b3c8d90f9d232e7701ed",
            "pk2_sha256": "5e92a601c7844475a26b8ed0a59e73f7975f0d0844802ff07297ce9da3fee7d0",
            "ct_sha256": "8147c06250aedb39660764e8967608c7970ffbd86132ef3d272ba76c112e3165",
            "ct1_sha256": "9c2d3ca853b7bffaec472fee64ccd497815d79dc4e3fcaab5ce498c75086461c",
            "ct2_uncloaked_sha256": "41e069782600e5d2bf263f0ed2c8ba847a6c5a2798ce66ad13a0c0a87d9cd02f",
            "ct2_cloaked_sha256": "ff17d9dfdce391b96c1999ee60ded1e31fc562d2c16ef4fd9a4234fbb2eb223d",
            "pk_digest": "c39c94d5bbf4f5224b2fc0e53fc63a871a7ee950c6c9c83e461d758d05ffd4a9",
            "h1": "2d4e28a37680cf6e9374b5c652333c8fa4c313a16deeb92a2144d105f72ea827",
            "h2": "1a6d08bbcfe369fd34e074a0190601e4c2006d3ba31cfb8017139c38fde6e33c",
            "ss1": "27d34f7282552ab684017559fa4a7d7744e1c3104cf696ba1c0d73b1a627c6aa",
            "ss2": "06cde987e281c53c103eadd8782c7edf06f3430ead9cf9750b9f7f3b91a645ba",
            "ss": "2e54a4867e66e668862ef0a37245d4e56e64292e8165458482c056c943bb3f69",
            "rej_ss_tamper_ct1": "f5ca83d9b4265371c516a43a15c1581129f813767f687ba361edf329cde07d6e",
            "rej_ss_tamper_ct2": "922029d685efbb22c641d03c038f2a344853373d4a1ac890cb9de7fd0c94f173",
        },
        {
            "pk_sha256": "0632600cbbe4bbd73141a6e599b533a051deda559577c5e0bf763040200dc443",
            "pk1_sha256": "53c5d6962ad8f77dc311319165878d08034dcf9bc0ee89ebcf875609c7a01937",
            "pk2_sha256": "0d5bfd475d447df3b99f68098dc36d024432776ac6c74be709bd6a4cdc343783",
            "ct_sha256": "f1ce6a89ba6508da71a0408a53ef88e5ee17f795e10c171f65ebcac44054fbd7",
            "ct1_sha256": "d9fff38ac459fe7c0cf4c936ce1e1aec6df253f4e39151de162ae569c63c530c",
            "ct2_uncloaked_sha256": "7ad9e00854cf0884807ec937257b2e835a7b35a931febc2ebe73e4bf3d424fa2",
            "ct2_cloaked_sha256": "6bb75708f3bbed1a27db1045da6bb766cf736752bf84e852389f118a7933705e",
            "pk_digest": "0f313a56c81f0025edc5440241df6e51f515ad8a523d63126b0be2c5c328d78d",
            "h1": "a1271c5666d86730435061e85d7740b4d3b2520bde6bae9a1cbd193bd3617a4d",
            "h2": "6ce84ceafa345f6de7ac28c67a6ea74be677905535c917588143f222d18608f6",
            "ss1": "44cd805462e0404b31a528e1883f591e2df5e7dd15dfe38e764cb19a07a5ed6d",
            "ss2": "f93e5edb2769e127a65e68d650e958bf803c57c03a184c83b56d8d355f573c30",
            "ss": "a59c68ead3e84a3248a51754d01a6f5fe49f5c13c8402f1bda513e07b47ebf51",
            "rej_ss_tamper_ct1": "fbba1a2d49b436e58ff2ec0d736287a80fdbfa414c8d3c9be2c9dda37f07d2f0",
            "rej_ss_tamper_ct2": "33b157ff0967ce88ed490226346731818261d543add22aec813aaa8d993223c9",
        },
        {
            "pk_sha256": "91c7bc216279894c4514e812110b28e47eff9911152478f852449fb06983aea5",
            "pk1_sha256": "665de9c93c29942646d1aa1cf12c1ddf847013b137b04e4da00384d634e2295c",
            "pk2_sha256": "03e404e006593a636f250411936d13caf3a983b97216f3a0243c042b4a4d7ecd",
            "ct_sha256": "c735f64a66b49793e69b3a5ee9323794a776de0d1c5122b6eca4131b26b9c264",
            "ct1_sha256": "f09861c190db1b64cee00658893bbbc5eecc9de89646f6b44b6cf980b3c2fe39",
            "ct2_uncloaked_sha256": "6d12cd05bbd2d1c2f6421824fde5e737668a109d15af5fe8d931bad762273616",
            "ct2_cloaked_sha256": "6d6949af6f731516fbe668e636b694815b93986e67ad75d3b9bd90e40726f290",
            "pk_digest": "54986efea407cd0b85bc19461e63fea623435133e6fea521f48718e2cd585ceb",
            "h1": "36db62b72b6925e9c4ce4bb99bdf0944242570379f3d958efc8e45fd5484d714",
            "h2": "ec1077c8cf5c31512d11482d00087ec5aea69d72b0beecfc85e4dc83ba293dfd",
            "ss1": "5ba228d7c30d877e978b7e1464bf525a06a26403386767e995b8d18142b411ce",
            "ss2": "e6e91faf895c1ce09c46383997dc937be19496853a196f563b477a1bd11561fd",
            "ss": "2107850a17ee39b08dfd2588b5fa0b30ca13b41f0b45b0f85a4d17f855246984",
            "rej_ss_tamper_ct1": "205a342d8ea46d70af99d579a454326a053d9fd0488bea8c33b0e1c50b91d449",
            "rej_ss_tamper_ct2": "eeeaf3aef5402b614a372888946335364951a6c1fdc4dd1cf3ec3d923a1e19b2",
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
