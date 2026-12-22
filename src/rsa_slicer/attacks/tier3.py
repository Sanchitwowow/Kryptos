import math
from rsa_slicer.attacks.tier1 import recover_from_factors
from rsa_slicer.models import ChallengeData
from rsa_slicer.rsa_core import egcd, int_to_bytes, iroot, modinv


def common_modulus(data: ChallengeData) -> tuple[bool, dict]:
    if len(data.e_list) < 2 or len(data.c_list) < 2:
        return False, {}

    e1, e2 = data.e_list[0], data.e_list[1]
    c1, c2 = data.c_list[0], data.c_list[1]
    g, a, b = egcd(e1, e2)
    if g != 1:
        return False, {}

    try:
        x = modinv(c1, data.n) if a < 0 else c1
        y = modinv(c2, data.n) if b < 0 else c2
        m = (pow(x, abs(a), data.n) * pow(y, abs(b), data.n)) % data.n
        return True, {
            "factors": [],
            "d": None,
            "plaintext": int_to_bytes(m),
            "detail": f"Recovered plaintext via common modulus (e1={e1}, e2={e2})",
        }
    except ValueError:
        return False, {}


def _crt(rems: list[int], mods: list[int]) -> int:
    total = 0
    prod = 1
    for m in mods:
        prod *= m

    for r, m in zip(rems, mods):
        p = prod // m
        total += r * p * modinv(p, m)

    return total % prod


def hastad_broadcast(data: ChallengeData) -> tuple[bool, dict]:
    e = data.e
    if e < 2 or e > 17:
        return False, {}
    if len(data.n_list) < e or len(data.c_list) < e:
        return False, {}

    mods = data.n_list[:e]
    cts = data.c_list[:e]

    for i in range(e):
        for j in range(i + 1, e):
            if math.gcd(mods[i], mods[j]) != 1:
                return False, {}

    val = _crt(cts, mods)
    m, ok = iroot(val, e)
    if ok:
        return True, {
            "factors": [],
            "d": None,
            "plaintext": int_to_bytes(m),
            "detail": f"Recovered plaintext via Hastad broadcast attack (e={e})",
        }

    return False, {}


def crt_leak(data: ChallengeData) -> tuple[bool, dict]:
    x = data.dp if data.dp is not None else data.dq
    if x is None:
        return False, {}

    for a in (2, 3, 5, 7, 11):
        g = math.gcd(pow(a, data.e * x, data.n) - a, data.n)
        if 1 < g < data.n:
            return recover_from_factors(data, [g, data.n // g], "Factored n from leaked CRT exponent (dp/dq)")

    return False, {}
