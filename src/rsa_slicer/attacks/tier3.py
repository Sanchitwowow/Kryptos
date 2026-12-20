import math
from rsa_slicer.attacks.tier1 import recover_from_factors
from rsa_slicer.models import ChallengeData
from rsa_slicer.rsa_core import egcd, int_to_bytes, iroot, modinv


def common_modulus(data: ChallengeData) -> tuple[bool, dict]:
    """Recover m given same n, two ciphertexts c1, c2, and coprime exponents e1, e2."""
    if len(data.e_list) < 2 or len(data.c_list) < 2:
        return False, {}

    e1, e2 = data.e_list[0], data.e_list[1]
    c1, c2 = data.c_list[0], data.c_list[1]
    g, a, b = egcd(e1, e2)
    if g != 1:
        return False, {}

    try:
        part1 = modinv(c1, data.n) if a < 0 else c1
        part2 = modinv(c2, data.n) if b < 0 else c2
        m = (pow(part1, abs(a), data.n) * pow(part2, abs(b), data.n)) % data.n
        return True, {
            "factors": [],
            "d": None,
            "plaintext": int_to_bytes(m),
            "detail": f"Recovered plaintext via common modulus (e1={e1}, e2={e2})",
        }
    except ValueError:
        return False, {}


def _crt(remainders: list[int], moduli: list[int]) -> int:
    """Chinese Remainder Theorem for pairwise coprime moduli."""
    total = 0
    prod = 1
    for m in moduli:
        prod *= m
    for r, m in zip(remainders, moduli):
        p = prod // m
        total += r * p * modinv(p, m)
    return total % prod


def hastad_broadcast(data: ChallengeData) -> tuple[bool, dict]:
    """Recover m when the same message is encrypted with small e under e distinct moduli."""
    e = data.e
    if e < 2 or e > 17:
        return False, {}
    if len(data.n_list) < e or len(data.c_list) < e:
        return False, {}

    moduli = data.n_list[:e]
    cts = data.c_list[:e]

    # Ensure moduli are pairwise coprime
    for i in range(e):
        for j in range(i + 1, e):
            if math.gcd(moduli[i], moduli[j]) != 1:
                return False, {}

    combined = _crt(cts, moduli)
    root, is_exact = iroot(combined, e)
    if is_exact:
        return True, {
            "factors": [],
            "d": None,
            "plaintext": int_to_bytes(root),
            "detail": f"Recovered plaintext via Hastad broadcast attack (e={e})",
        }
    return False, {}


def crt_leak(data: ChallengeData) -> tuple[bool, dict]:
    """Factor n when dp or dq is leaked."""
    hint = data.dp if data.dp is not None else data.dq
    if hint is None:
        return False, {}

    # Pick a random base a; a^(e*dp) ≡ a (mod p), so gcd(a^(e*dp) - a, n) often splits n
    for a in (2, 3, 5, 7, 11):
        val = pow(a, data.e * hint, data.n) - a
        g = math.gcd(val, data.n)
        if 1 < g < data.n:
            return recover_from_factors(data, [g, data.n // g], "Factored n from leaked CRT exponent (dp/dq)")

    return False, {}
