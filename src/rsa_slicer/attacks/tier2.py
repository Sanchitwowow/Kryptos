import math
from rsa_slicer.attacks.tier1 import recover_from_factors
from rsa_slicer.models import ChallengeData
from rsa_slicer.rsa_core import int_to_bytes, iroot


def small_e(data: ChallengeData) -> tuple[bool, dict]:
    """Check if c = m^e without wrapping around n (i.e. m^e < n)."""
    if data.c is None or data.e > 17:
        return False, {}

    root, is_exact = iroot(data.c, data.e)
    if is_exact and pow(root, data.e, data.n) == data.c:
        return True, {
            "factors": [],
            "d": None,
            "plaintext": int_to_bytes(root),
            "detail": f"Exact integer {data.e}-th root found (m^e < n)",
        }
    return False, {}


def _continued_fraction(num: int, den: int) -> list[int]:
    """Expand num/den into continued fraction quotients [a0, a1, ...]."""
    quotients = []
    while den != 0:
        q = num // den
        quotients.append(q)
        num, den = den, num - q * den
    return quotients


def _convergents(quotients: list[int]) -> list[tuple[int, int]]:
    """Yield (k, d) convergents from continued fraction quotients."""
    convs = []
    p_prev, p_curr = 0, 1
    q_prev, q_curr = 1, 0
    for q in quotients:
        p_next = q * p_curr + p_prev
        q_next = q * q_curr + q_prev
        convs.append((p_next, q_next))
        p_prev, p_curr = p_curr, p_next
        q_prev, q_curr = q_curr, q_next
    return convs


def wiener(data: ChallengeData) -> tuple[bool, dict]:
    """Recover small private exponent d via continued fractions of e/n."""
    n, e = data.n, data.e
    quotients = _continued_fraction(e, n)

    for k, d in _convergents(quotients):
        if k == 0 or d == 0:
            continue
        if (e * d - 1) % k != 0:
            continue

        phi = (e * d - 1) // k
        # Solve x^2 - (n - phi + 1)x + n = 0
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue

        root, is_exact = iroot(disc, 2)
        if not is_exact:
            continue

        if (s + root) % 2 == 0:
            p = (s + root) // 2
            q = (s - root) // 2
            if p * q == n and 1 < p < n:
                return recover_from_factors(data, [p, q], f"Wiener recovered small d ({d.bit_length()} bits)")

    return False, {}
