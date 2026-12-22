from rsa_slicer.attacks.tier1 import recover_from_factors
from rsa_slicer.models import ChallengeData
from rsa_slicer.rsa_core import int_to_bytes, iroot


def small_e(data: ChallengeData) -> tuple[bool, dict]:
    if data.c is None or data.e > 17:
        return False, {}

    m, ok = iroot(data.c, data.e)
    if ok and pow(m, data.e, data.n) == data.c:
        return True, {
            "factors": [],
            "d": None,
            "plaintext": int_to_bytes(m),
            "detail": f"Exact integer {data.e}-th root found (m^e < n)",
        }

    return False, {}


def _continued_fraction(a: int, b: int) -> list[int]:
    cf = []
    while b != 0:
        q = a // b
        cf.append(q)
        a, b = b, a - q * b
    return cf


def _convergents(cf: list[int]) -> list[tuple[int, int]]:
    res = []
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for a in cf:
        p = a * p1 + p0
        q = a * q1 + q0
        res.append((p, q))
        p0, p1 = p1, p
        q0, q1 = q1, q
    return res


def wiener(data: ChallengeData) -> tuple[bool, dict]:
    n = data.n
    e = data.e
    cf = _continued_fraction(e, n)

    for k, d in _convergents(cf):
        if k == 0 or d == 0:
            continue
        if (e * d - 1) % k != 0:
            continue

        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue

        r, ok = iroot(disc, 2)
        if not ok:
            continue

        if (s + r) % 2 == 0:
            p = (s + r) // 2
            q = (s - r) // 2
            if p * q == n and 1 < p < n:
                return recover_from_factors(data, [p, q], f"Wiener recovered small d ({d.bit_length()} bits)")

    return False, {}
