import base64
import hashlib
from typing import Optional

from typing_extensions import List

# FIPS 204 parameters for ML-DSA-44
Q = 8380417
N = 256
D = 13
K = 4
L = 4
ETA = 2

# NTT zetas in bit-reversed order (FIPS 204 Appendix B)
ZETAS = [
    0,
    25847,
    -2608894,
    -518909,
    237124,
    -777960,
    -876248,
    466468,
    1826347,
    2353451,
    -359251,
    -2091905,
    3119733,
    -2884855,
    3111497,
    2680103,
    2725464,
    1024112,
    -1079900,
    3585928,
    -549488,
    -1119584,
    2619752,
    -2108549,
    -2118186,
    -3859737,
    -1399561,
    -3277672,
    1757237,
    -19422,
    4010497,
    280005,
    2706023,
    95776,
    3077325,
    3530437,
    -1661693,
    -3592148,
    -2537516,
    3915439,
    -3861115,
    -3043716,
    3574422,
    -2867647,
    3539968,
    -300467,
    2348700,
    -539299,
    -1699267,
    -1643818,
    3505694,
    -3821735,
    3507263,
    -2140649,
    -1600420,
    3699596,
    811944,
    531354,
    954230,
    3881043,
    3900724,
    -2556880,
    2071892,
    -2797779,
    -3930395,
    -1528703,
    -3677745,
    -3041255,
    -1452451,
    3475950,
    2176455,
    -1585221,
    -1257611,
    1939314,
    -4083598,
    -1000202,
    -3190144,
    -3157330,
    -3632928,
    126922,
    3412210,
    -983419,
    2147896,
    2715295,
    -2967645,
    -3693493,
    -411027,
    -2477047,
    -671102,
    -1228525,
    -22981,
    -1308169,
    -381987,
    1349076,
    1852771,
    -1430430,
    -3343383,
    264944,
    508951,
    3097992,
    44288,
    -1100098,
    904516,
    3958618,
    -3724342,
    -8578,
    1653064,
    -3249728,
    2389356,
    -210977,
    759969,
    -1316856,
    189548,
    -3553272,
    3159746,
    -1851402,
    -2409325,
    -177440,
    1315589,
    1341330,
    1285669,
    -1584928,
    -812732,
    -1439742,
    -3019102,
    -3881060,
    -3628969,
    3839961,
    2091667,
    3407706,
    2316500,
    3817976,
    -3342478,
    2244091,
    -2446433,
    -3562462,
    266997,
    2434439,
    -1235728,
    3513181,
    -3520352,
    -3759364,
    -1197226,
    -3193378,
    900702,
    1859098,
    909542,
    819034,
    495491,
    -1613174,
    -43260,
    -522500,
    -655327,
    -3122442,
    2031748,
    3207046,
    -3556995,
    -525098,
    -768622,
    -3595838,
    342297,
    286988,
    -2437823,
    4108315,
    3437287,
    -3342277,
    1735879,
    203044,
    2842341,
    2691481,
    -2590150,
    1265009,
    4055324,
    1247620,
    2486353,
    1595974,
    -3767016,
    1250494,
    2635921,
    -3548272,
    -2994039,
    1869119,
    1903435,
    -1050970,
    -1333058,
    1237275,
    -3318210,
    -1430225,
    -451100,
    1312455,
    3306115,
    -1962642,
    -1279661,
    1917081,
    -2546312,
    -1374803,
    1500165,
    777191,
    2235880,
    3406031,
    -542412,
    -2831860,
    -1671176,
    -1846953,
    -2584293,
    -3724270,
    594136,
    -3776993,
    -2013608,
    2432395,
    2454455,
    -164721,
    1957272,
    3369112,
    185531,
    -1207385,
    -3183426,
    162844,
    1616392,
    3014001,
    810149,
    1652634,
    -3694233,
    -1799107,
    -3038916,
    3523897,
    3866901,
    269760,
    2213111,
    -975884,
    1717735,
    472078,
    -426683,
    1723600,
    -1803090,
    1910376,
    -1667432,
    -1104333,
    -260646,
    -3833893,
    -2939036,
    -2235985,
    -420899,
    -2286327,
    183443,
    -976891,
    1612842,
    -3545687,
    -554416,
    3919660,
    -48306,
    -1362209,
    3937738,
    1400424,
    -846154,
    1976782,
]


def _ntt(a: list[int]) -> list[int]:
    w = list(a)
    k = 0
    length = 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            k += 1
            zeta = ZETAS[k]
            for j in range(start, start + length):
                t = (zeta * w[j + length]) % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length >>= 1
    return w


def _inv_ntt(a: list[int]) -> list[int]:
    w = list(a)
    k = 256
    length = 1
    while length < N:
        for start in range(0, N, 2 * length):
            k -= 1
            zeta = -ZETAS[k]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (zeta * (t - w[j + length])) % Q
        length <<= 1
    # Multiply by 256^-1 mod Q = 8347681
    inv_256 = 8347681
    return [(x * inv_256) % Q for x in w]


def _rej_ntt_poly(rho: bytes, i: int, j: int) -> list[int]:
    """FIPS 204 Algorithm 30: RejNTTPoly."""
    xof = hashlib.shake_128(rho + bytes([j, i]))
    stream = xof.digest(840)  # Sufficient bytes for 256 rejections
    coeffs: List[int] = []
    pos = 0
    while len(coeffs) < N:
        if pos + 3 > len(stream):
            stream = xof.digest(len(stream) + 256)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        val = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)
        if val < Q:
            coeffs.append(val)
    return coeffs


def _rej_bounded_poly(rho_prime: bytes, nonce: int) -> list[int]:
    """FIPS 204 Algorithm 31: RejBoundedPoly for eta = 2."""
    xof = hashlib.shake_256(rho_prime + nonce.to_bytes(2, "little"))
    stream = xof.digest(256)
    coeffs: List[int] = []
    pos = 0
    while len(coeffs) < N:
        if pos >= len(stream):
            stream = xof.digest(len(stream) + 128)
        z = stream[pos]
        pos += 1
        z0 = z & 0x0F
        z1 = z >> 4
        if z0 < 15:
            coeffs.append((ETA - (z0 % 5)) % Q)
        if z1 < 15 and len(coeffs) < N:
            coeffs.append((ETA - (z1 % 5)) % Q)
    return coeffs


def _power2round(r: int) -> tuple[int, int]:
    """FIPS 204 Algorithm 35: Power2Round."""
    r = r % Q
    r0 = r & ((1 << D) - 1)
    if r0 > (1 << (D - 1)):
        r0 -= 1 << D
    r1 = (r - r0) >> D
    return r1, r0


def _simple_bit_pack_10(poly: list[int]) -> bytes:
    """FIPS 204 Algorithm 16: SimpleBitPack for b = 2^10 - 1 (10-bit coefficients)."""
    out = bytearray()
    for i in range(0, N, 4):
        c0, c1, c2, c3 = poly[i], poly[i + 1], poly[i + 2], poly[i + 3]
        out.append(c0 & 0xFF)
        out.append(((c0 >> 8) | (c1 << 2)) & 0xFF)
        out.append(((c1 >> 6) | (c2 << 4)) & 0xFF)
        out.append(((c2 >> 4) | (c3 << 6)) & 0xFF)
        out.append((c3 >> 2) & 0xFF)
    return bytes(out)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mldsa44_seed_to_jwk(seed_hex: str, kid: Optional[str] = None) -> dict:
    """Derive RFC 9964 JWK components (priv and pub) from a 32-byte ML-DSA-44 hex seed."""
    xi = bytes.fromhex(seed_hex)
    if len(xi) != 32:
        raise ValueError(f"Seed must be 32 bytes (64 hex chars), got {len(xi)} bytes.")

    # FIPS 204 Algorithm 6: ML-DSA.KeyGen_internal
    h = hashlib.shake_256(xi + bytes([K, L])).digest(128)
    rho, rho_prime, _k_seed = h[:32], h[32:96], h[96:128]  # noqa: F841

    # ExpandA: K x L matrix in NTT domain
    a_hat = [[_rej_ntt_poly(rho, i, j) for j in range(L)] for i in range(K)]

    # ExpandS: secret vectors s1 (length L) and s2 (length K)
    s1 = [_rej_bounded_poly(rho_prime, idx) for idx in range(L)]
    s2 = [_rej_bounded_poly(rho_prime, L + idx) for idx in range(K)]

    # Compute t = NTT^-1(A_hat * NTT(s1)) + s2
    s1_hat = [_ntt(p) for p in s1]
    t1 = []
    for i in range(K):
        acc = [0] * N
        for j in range(L):
            for coeff_idx in range(N):
                acc[coeff_idx] = (
                    acc[coeff_idx] + a_hat[i][j][coeff_idx] * s1_hat[j][coeff_idx]
                ) % Q
        t_i = [(x + y) % Q for x, y in zip(_inv_ntt(acc), s2[i])]
        t1.append([_power2round(c)[0] for c in t_i])

    # pkEncode(rho, t1): 32-byte rho + 4 * 320-byte packed t1 = 1312 bytes
    pk = rho + b"".join(_simple_bit_pack_10(poly) for poly in t1)

    jwk = {
        "kty": "AKP",
        "alg": "ML-DSA-44",
        "pub": _b64url(pk),
        "priv": _b64url(xi),
    }
    if kid is not None:
        jwk["kid"] = kid
    return jwk
