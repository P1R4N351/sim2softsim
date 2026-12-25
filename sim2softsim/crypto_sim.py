# SPDX-License-Identifier: GPL-3.0-or-later
"""3GPP Milenage (TS 35.206), GSM C2/C3 (TS 33.102), and COMP128v1 algorithms.

COMP128v1 compression tables match Osmocom libosmocore src/gsm/comp128.c
(GPL-2.0+, (C) 2009 Sylvain Munaut). AES-128 uses the cryptography package.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_KEY_LEN = 16

# COMP128v1 compression tables from Osmocom libosmocore src/gsm/comp128.c.
_COMP128_T0: tuple[int, ...] = (
    102, 177, 186, 162,   2, 156, 112,  75,  55,  25,   8,  12, 251, 193, 246, 188,
    109, 213, 151,  53,  42,  79, 191, 115, 233, 242, 164, 223, 209, 148, 108, 161,
    252,  37, 244,  47,  64, 211,   6, 237, 185, 160, 139, 113,  76, 138,  59,  70,
     67,  26,  13, 157,  63, 179, 221,  30, 214,  36, 166,  69, 152, 124, 207, 116,
    247, 194,  41,  84,  71,   1,  49,  14,  95,  35, 169,  21,  96,  78, 215, 225,
    182, 243,  28,  92, 201, 118,   4,  74, 248, 128,  17,  11, 146, 132, 245,  48,
    149,  90, 120,  39,  87, 230, 106, 232, 175,  19, 126, 190, 202, 141, 137, 176,
    250,  27, 101,  40, 219, 227,  58,  20,  51, 178,  98, 216, 140,  22,  32, 121,
     61, 103, 203,  72,  29, 110,  85, 212, 180, 204, 150, 183,  15,  66, 172, 196,
     56, 197, 158,   0, 100,  45, 153,   7, 144, 222, 163, 167,  60, 135, 210, 231,
    174, 165,  38, 249, 224,  34, 220, 229, 217, 208, 241,  68, 206, 189, 125, 255,
    239,  54, 168,  89, 123, 122,  73, 145, 117, 234, 143,  99, 129, 200, 192,  82,
    104, 170, 136, 235,  93,  81, 205, 173, 236,  94, 105,  52,  46, 228, 198,   5,
     57, 254,  97, 155, 142, 133, 199, 171, 187,  50,  65, 181, 127, 107, 147, 226,
    184, 218, 131,  33,  77,  86,  31,  44,  88,  62, 238,  18,  24,  43, 154,  23,
     80, 159, 134, 111,   9, 114,   3,  91,  16, 130,  83,  10, 195, 240, 253, 119,
    177, 102, 162, 186, 156,   2,  75, 112,  25,  55,  12,   8, 193, 251, 188, 246,
    213, 109,  53, 151,  79,  42, 115, 191, 242, 233, 223, 164, 148, 209, 161, 108,
     37, 252,  47, 244, 211,  64, 237,   6, 160, 185, 113, 139, 138,  76,  70,  59,
     26,  67, 157,  13, 179,  63,  30, 221,  36, 214,  69, 166, 124, 152, 116, 207,
    194, 247,  84,  41,   1,  71,  14,  49,  35,  95,  21, 169,  78,  96, 225, 215,
    243, 182,  92,  28, 118, 201,  74,   4, 128, 248,  11,  17, 132, 146,  48, 245,
     90, 149,  39, 120, 230,  87, 232, 106,  19, 175, 190, 126, 141, 202, 176, 137,
     27, 250,  40, 101, 227, 219,  20,  58, 178,  51, 216,  98,  22, 140, 121,  32,
    103,  61,  72, 203, 110,  29, 212,  85, 204, 180, 183, 150,  66,  15, 196, 172,
    197,  56,   0, 158,  45, 100,   7, 153, 222, 144, 167, 163, 135,  60, 231, 210,
    165, 174, 249,  38,  34, 224, 229, 220, 208, 217,  68, 241, 189, 206, 255, 125,
     54, 239,  89, 168, 122, 123, 145,  73, 234, 117,  99, 143, 200, 129,  82, 192,
    170, 104, 235, 136,  81,  93, 173, 205,  94, 236,  52, 105, 228,  46,   5, 198,
    254,  57, 155,  97, 133, 142, 171, 199,  50, 187, 181,  65, 107, 127, 226, 147,
    218, 184,  33, 131,  86,  77,  44,  31,  62,  88,  18, 238,  43,  24,  23, 154,
    159,  80, 111, 134, 114,   9,  91,   3, 130,  16,  10,  83, 240, 195, 119, 253,
)
_COMP128_T1: tuple[int, ...] = (
     19,  11,  80, 114,  43,   1,  69,  94,  39,  18, 127, 117,  97,   3,  85,  43,
     27, 124,  70,  83,  47,  71,  63,  10,  47,  89,  79,   4,  14,  59,  11,   5,
     35, 107, 103,  68,  21,  86,  36,  91,  85, 126,  32,  50, 109,  94, 120,   6,
     53,  79,  28,  45,  99,  95,  41,  34,  88,  68,  93,  55, 110, 125, 105,  20,
     90,  80,  76,  96,  23,  60,  89,  64, 121,  56,  14,  74, 101,   8,  19,  78,
     76,  66, 104,  46, 111,  50,  32,   3,  39,   0,  58,  25,  92,  22,  18,  51,
     57,  65, 119, 116,  22, 109,   7,  86,  59,  93,  62, 110,  78,  99,  77,  67,
     12, 113,  87,  98, 102,   5,  88,  33,  38,  56,  23,   8,  75,  45,  13,  75,
     95,  63,  28,  49, 123, 120,  20, 112,  44,  30,  15,  98, 106,   2, 103,  29,
     82, 107,  42, 124,  24,  30,  41,  16, 108, 100, 117,  40,  73,  40,   7, 114,
     82, 115,  36, 112,  12, 102, 100,  84,  92,  48,  72,  97,   9,  54,  55,  74,
    113, 123,  17,  26,  53,  58,   4,   9,  69, 122,  21, 118,  42,  60,  27,  73,
    118, 125,  34,  15,  65, 115,  84,  64,  62,  81,  70,   1,  24, 111, 121,  83,
    104,  81,  49, 127,  48, 105,  31,  10,   6,  91,  87,  37,  16,  54, 116, 126,
     31,  38,  13,   0,  72, 106,  77,  61,  26,  67,  46,  29,  96,  37,  61,  52,
    101,  17,  44, 108,  71,  52,  66,  57,  33,  51,  25,  90,   2, 119, 122,  35,
)
_COMP128_T2: tuple[int, ...] = (
     52,  50,  44,   6,  21,  49,  41,  59,  39,  51,  25,  32,  51,  47,  52,  43,
     37,   4,  40,  34,  61,  12,  28,   4,  58,  23,   8,  15,  12,  22,   9,  18,
     55,  10,  33,  35,  50,   1,  43,   3,  57,  13,  62,  14,   7,  42,  44,  59,
     62,  57,  27,   6,   8,  31,  26,  54,  41,  22,  45,  20,  39,   3,  16,  56,
     48,   2,  21,  28,  36,  42,  60,  33,  34,  18,   0,  11,  24,  10,  17,  61,
     29,  14,  45,  26,  55,  46,  11,  17,  54,  46,   9,  24,  30,  60,  32,   0,
     20,  38,   2,  30,  58,  35,   1,  16,  56,  40,  23,  48,  13,  19,  19,  27,
     31,  53,  47,  38,  63,  15,  49,   5,  37,  53,  25,  36,  63,  29,   5,   7,
)
_COMP128_T3: tuple[int, ...] = (
      1,   5,  29,   6,  25,   1,  18,  23,  17,  19,   0,   9,  24,  25,   6,  31,
     28,  20,  24,  30,   4,  27,   3,  13,  15,  16,  14,  18,   4,   3,   8,   9,
     20,   0,  12,  26,  21,   8,  28,   2,  29,   2,  15,   7,  11,  22,  14,  10,
     17,  21,  12,  30,  26,  27,  16,  31,  11,   7,  13,  23,  10,   5,  22,  19,
)
_COMP128_T4: tuple[int, ...] = (
     15,  12,  10,   4,   1,  14,  11,   7,   5,   0,  14,   7,   1,   2,  13,   8,
     10,   3,   4,   9,   6,   0,   3,   2,   5,   6,   8,   9,  11,  13,  15,  12,
)
_COMP128_TABLES: tuple[tuple[int, ...], ...] = (
    _COMP128_T0,
    _COMP128_T1,
    _COMP128_T2,
    _COMP128_T3,
    _COMP128_T4,
)


def _require_len(name: str, data: bytes, expected: int) -> None:
    if len(data) != expected:
        raise ValueError(f"{name} must be {expected} bytes, got {len(data)}")


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b), "xor operand length mismatch"
    return bytes(x ^ y for x, y in zip(a, b))


def _rot_left_bytes(data: bytes, nbytes: int) -> bytes:
    shift = nbytes % _KEY_LEN
    return data[shift:] + data[:shift]


def _aes128_ecb_block(key: bytes, block: bytes) -> bytes:
    _require_len("key", key, _KEY_LEN)
    _require_len("block", block, _KEY_LEN)
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def _c_const(index: int) -> bytes:
    buf = bytearray(_KEY_LEN)
    buf[15] = index & 0xFF
    return bytes(buf)


def derive_opc(ki: bytes, op: bytes) -> bytes:
    """Derive 16-byte OPc = AES_Ki(OP) XOR OP (3GPP TS 35.206)."""
    _require_len("ki", ki, _KEY_LEN)
    _require_len("op", op, _KEY_LEN)
    return _xor_bytes(_aes128_ecb_block(ki, op), op)


def _milenage_temp(ki: bytes, opc: bytes, rand: bytes) -> bytes:
    _require_len("ki", ki, _KEY_LEN)
    _require_len("opc", opc, _KEY_LEN)
    _require_len("rand", rand, _KEY_LEN)
    return _aes128_ecb_block(ki, _xor_bytes(rand, opc))


def _milenage_out(ki: bytes, opc: bytes, temp: bytes, r_bytes: int, c_idx: int) -> bytes:
    rotated = _rot_left_bytes(_xor_bytes(temp, opc), r_bytes)
    inp = _xor_bytes(rotated, _c_const(c_idx))
    return _xor_bytes(_aes128_ecb_block(ki, inp), opc)


def milenage_f1_f1star(
    ki: bytes, opc: bytes, rand: bytes, sqn: bytes, amf: bytes
) -> tuple[bytes, bytes]:
    """Compute Milenage (MAC-A, MAC-S) per 3GPP TS 35.206 (r1 = 64 bits = 8 bytes)."""
    _require_len("sqn", sqn, 6)
    _require_len("amf", amf, 2)
    temp = _milenage_temp(ki, opc, rand)
    in1 = sqn + amf + sqn + amf
    rotated = _rot_left_bytes(_xor_bytes(in1, opc), 8)
    out1 = _xor_bytes(_aes128_ecb_block(ki, _xor_bytes(temp, rotated)), opc)
    return out1[:8], out1[8:16]


def milenage_f2345(ki: bytes, opc: bytes, rand: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Compute Milenage (RES, CK, IK, AK) per 3GPP TS 35.206."""
    temp = _milenage_temp(ki, opc, rand)
    out2 = _milenage_out(ki, opc, temp, 0, 1)
    out3 = _milenage_out(ki, opc, temp, 4, 2)
    out4 = _milenage_out(ki, opc, temp, 8, 4)
    return out2[8:16], out3, out4, out2[:6]


def milenage_f5star(ki: bytes, opc: bytes, rand: bytes) -> bytes:
    """Compute Milenage AK* (resync anonymity key) per 3GPP TS 35.206."""
    temp = _milenage_temp(ki, opc, rand)
    out5 = _milenage_out(ki, opc, temp, 12, 8)
    return out5[:6]


def milenage_build_autn(
    ki: bytes, opc: bytes, rand: bytes, sqn: int, amf: bytes = b"\x80\x00"
) -> bytes:
    """Construct a valid 16-byte AUTN = (SQN^AK) || AMF || MAC-A."""
    if sqn < 0 or sqn >= (1 << 48):
        raise ValueError("sqn must fit in 48 bits")
    sqn_bytes = sqn.to_bytes(6, "big")
    _, _, _, ak = milenage_f2345(ki, opc, rand)
    mac_a, _ = milenage_f1_f1star(ki, opc, rand, sqn_bytes, amf)
    return _xor_bytes(sqn_bytes, ak) + amf + mac_a


def milenage_verify_auts(
    ki: bytes, opc: bytes, rand: bytes, auts: bytes
) -> tuple[bool, int]:
    """Verify 14-byte AUTS and return (mac_valid, sqn_ms)."""
    _require_len("auts", auts, 14)
    ak_star = milenage_f5star(ki, opc, rand)
    sqn_ms_bytes = _xor_bytes(auts[:6], ak_star)
    _, mac_s = milenage_f1_f1star(ki, opc, rand, sqn_ms_bytes, b"\x00\x00")
    return (mac_s == auts[6:14]), int.from_bytes(sqn_ms_bytes, "big")


def milenage_gsm_c2_c3(res: bytes, ck: bytes, ik: bytes) -> tuple[bytes, bytes]:
    """Derive GSM (SRES, Kc) from 3G Milenage tuple per TS 33.102 6.8.1.2."""
    _require_len("res", res, 8)
    _require_len("ck", ck, 16)
    _require_len("ik", ik, 16)
    sres = _xor_bytes(res[:4], res[4:8])
    kc = _xor_bytes(_xor_bytes(ck[:8], ck[8:16]), _xor_bytes(ik[:8], ik[8:16]))
    return sres, kc


def _comp128_round(x: list[int], n: int, tbl: tuple[int, ...]) -> None:
    m = 4 - n
    mask = (32 << m) - 1
    for i in range(1 << n):
        base = i * (2 << m)
        step = 1 << m
        for j in range(step):
            a = base + j
            b = a + step
            y = (x[a] + (x[b] << 1)) & mask
            z = ((x[a] << 1) + x[b]) & mask
            x[a] = tbl[y]
            x[b] = tbl[z]


def _comp128_compress(x: list[int]) -> None:
    for n in range(5):
        _comp128_round(x, n, _COMP128_TABLES[n])


def _comp128_permute(x: list[int]) -> None:
    bits = [1 if (x[i >> 2] & (1 << (3 - (i & 3)))) else 0 for i in range(128)]
    for idx in range(16, 32):
        x[idx] = 0
    for i in range(128):
        x[(i >> 3) + 16] |= bits[(i * 17) & 127] << (7 - (i & 7))


# COMP128v2/v3 tables from Osmocom libosmocore src/gsm/comp128v23.c (GPL-2.0+).
_COMP128V23_T0: tuple[int, ...] = (
    197, 235,  60, 151,  98,  96,   3, 100, 248, 118,  42, 117, 172, 211, 181, 203,
     61, 126, 156,  87, 149, 224,  55, 132, 186,  63, 238, 255,  85,  83, 152,  33,
    160, 184, 210, 219, 159,  11, 180, 194, 130, 212, 147,   5, 215,  92,  27,  46,
    113, 187,  52,  25, 185,  79, 221,  48,  70,  31, 101,  15, 195, 201,  50, 222,
    137, 233, 229, 106, 122, 183, 178, 177, 144, 207, 234, 182,  37, 254, 227, 231,
     54, 209, 133,  65, 202,  69, 237, 220, 189, 146, 120,  68,  21, 125,  38,  30,
      2, 155,  53, 196, 174, 176,  51, 246, 167,  76, 110,  20,  82, 121, 103, 112,
     56, 173,  49, 217, 252,   0, 114, 228, 123,  12,  93, 161, 253, 232, 240, 175,
     67, 128,  22, 158,  89,  18,  77, 109, 190,  17,  62,   4, 153, 163,  59, 145,
    138,   7,  74, 205,  10, 162,  80,  45, 104, 111, 150, 214, 154,  28, 191, 169,
    213,  88, 193, 198, 200, 245,  39, 164, 124,  84,  78,   1, 188, 170,  23,  86,
    226, 141,  32,   6, 131, 127, 199,  40, 135,  16,  57,  71,  91, 225, 168, 242,
    206,  97, 166,  44,  14,  90, 236, 239, 230, 244, 223, 108, 102, 119, 148, 251,
     29, 216,   8,   9, 249, 208,  24, 105,  94,  34,  64,  95, 115,  72, 134, 204,
     43, 247, 243, 218,  47,  58,  73, 107, 241, 179, 116,  66,  36, 143,  81, 250,
    139,  19,  13, 142, 140, 129, 192,  99, 171, 157, 136,  41,  75,  35, 165,  26,
)
_COMP128V23_T1: tuple[int, ...] = (
    170,  42,  95, 141, 109,  30,  71,  89,  26, 147, 231, 205, 239, 212, 124, 129,
    216,  79,  15, 185, 153,  14, 251, 162,   0, 241, 172, 197,  43,  10, 194, 235,
      6,  20,  72,  45, 143, 104, 161, 119,  41, 136,  38, 189, 135,  25,  93,  18,
    224, 171, 252, 195,  63,  19,  58, 165,  23,  55, 133, 254, 214, 144, 220, 178,
    156,  52, 110, 225,  97, 183, 140,  39,  53,  88, 219, 167,  16, 198,  62, 222,
     76, 139, 175,  94,  51, 134, 115,  22,  67,   1, 249, 217,   3,   5, 232, 138,
     31,  56, 116, 163,  70, 128, 234, 132, 229, 184, 244,  13,  34,  73, 233, 154,
    179, 131, 215, 236, 142, 223,  27,  57, 246, 108, 211,   8, 253,  85,  66, 245,
    193,  78, 190,   4,  17,   7, 150, 127, 152, 213,  37, 186,   2, 243,  46, 169,
     68, 101,  60, 174, 208, 158, 176,  69, 238, 191,  90,  83, 166, 125,  77,  59,
     21,  92,  49, 151, 168,  99,   9,  50, 146, 113, 117, 228,  65, 230,  40,  82,
     54, 237, 227, 102,  28,  36, 107,  24,  44, 126, 206, 201,  61, 114, 164, 207,
    181,  29,  91,  64, 221, 255,  48, 155, 192, 111, 180, 210, 182, 247, 203, 148,
    209,  98, 173,  11,  75, 123, 250, 118,  32,  47, 240, 202,  74, 177, 100,  80,
    196,  33, 248,  86, 157, 137, 120, 130,  84, 204, 122,  81, 242, 188, 200, 149,
    226, 218, 160, 187, 106,  35,  87, 105,  96, 145, 199, 159,  12, 121, 103, 112,
)


def _comp128v23_internal(kxor: bytes, rand_mix: bytes) -> bytes:
    km_rm = bytearray(rand_mix) + bytearray(kxor)
    temp = bytearray(16)
    for i in range(5):
        for z in range(16):
            temp[z] = _COMP128V23_T0[_COMP128V23_T1[km_rm[16 + z]] ^ km_rm[z]]
        for j in range(1 << i):
            for k in range(1 << (4 - i)):
                src = (k << i) + j
                km_rm[((2 * k + 1) << i) + j] = _COMP128V23_T0[
                    _COMP128V23_T1[temp[src]] ^ km_rm[src + 16]
                ]
                km_rm[(k << (i + 1)) + j] = temp[src]
    output = bytearray(16)
    for i in range(16):
        for j in range(8):
            bit_idx = (19 * (j + 8 * i) + 19) % 256
            bit = (km_rm[bit_idx // 8] >> ((3 * j + 3) % 8)) & 1
            output[i] ^= bit << j
    return bytes(output)


def comp128v3(ki: bytes, rand: bytes) -> tuple[bytes, bytes]:
    """Compute COMP128v3 (SRES[4], Kc[8]) matching Osmocom libosmocore."""
    _require_len("ki", ki, _KEY_LEN)
    _require_len("rand", rand, _KEY_LEN)
    k_mix = ki[::-1]
    rand_mix = rand[::-1]
    katyvasz = _xor_bytes(k_mix, rand_mix)
    for _ in range(8):
        rand_mix = _comp128v23_internal(katyvasz, rand_mix)
    output = rand_mix[::-1]
    return output[:4], output[8:16]


def comp128v2(ki: bytes, rand: bytes) -> tuple[bytes, bytes]:
    """Compute COMP128v2 (SRES[4], Kc[8] with last 10 bits zeroed)."""
    sres, kc = comp128v3(ki, rand)
    kc_arr = bytearray(kc)
    kc_arr[6] &= 0xFC
    kc_arr[7] = 0
    return sres, bytes(kc_arr)


def comp128v1(ki: bytes, rand: bytes) -> tuple[bytes, bytes]:
    """Compute legacy GSM COMP128v1 (SRES[4], Kc[8]) for test/verification only."""
    _require_len("ki", ki, _KEY_LEN)
    _require_len("rand", rand, _KEY_LEN)
    x = [0] * 16 + list(rand)
    for _ in range(7):
        x[:16] = list(ki)
        _comp128_compress(x)
        _comp128_permute(x)
    x[:16] = list(ki)
    _comp128_compress(x)
    sres = bytes((x[i] << 4) | x[i + 1] for i in range(0, 8, 2))
    kc = bytearray(8)
    for i in range(0, 12, 2):
        kc[i >> 1] = ((x[i + 18] << 6) | (x[i + 19] << 2) | (x[i + 20] >> 2)) & 0xFF
    kc[6] = ((x[30] << 6) | (x[31] << 2)) & 0xFF
    kc[7] = 0
    return sres, bytes(kc)
