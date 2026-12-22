import math
import random
from rsa_slicer.models import ChallengeData
from rsa_slicer.rsa_core import decrypt_int, int_to_bytes, is_probable_prime, modinv


def recover_from_factors(data: ChallengeData, factors: list[int], detail: str) -> tuple[bool, dict]:
    phi = 1
    for p in factors:
        phi *= p - 1

    d = None
    pt = None
    if math.gcd(data.e, phi) == 1:
        d = modinv(data.e, phi)
        if data.c is not None:
            pt = int_to_bytes(decrypt_int(data.c, d, data.n))

    return True, {
        "factors": sorted(factors),
        "d": d,
        "plaintext": pt,
        "detail": detail,
    }


def trial_division(data: ChallengeData, limit: int = 1_000_000) -> tuple[bool, dict]:
    n = data.n
    factors = []

    while n % 2 == 0:
        factors.append(2)
        n //= 2

    i = 3
    while i <= limit and i * i <= n:
        while n % i == 0:
            factors.append(i)
            n //= i
        i += 2

    if not factors:
        return False, {}

    if n > 1:
        if is_probable_prime(n):
            factors.append(n)
        else:
            return False, {}

    return recover_from_factors(data, factors, f"Found small factor(s) via trial division (limit={limit})")


def fermat(data: ChallengeData, max_iters: int = 200_000) -> tuple[bool, dict]:
    n = data.n
    if n % 2 == 0:
        return recover_from_factors(data, [2, n // 2], "Modulus is even")

    a = math.isqrt(n)
    if a * a < n:
        a += 1

    for step in range(1, max_iters + 1):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p > 1 and q > 1 and p * q == n:
                return recover_from_factors(data, [p, q], f"Fermat converged in {step} iteration(s)")
        a += 1

    return False, {}


def _pollard_rho_once(n: int, max_steps: int = 200_000) -> int | None:
    if n % 2 == 0:
        return 2

    for _ in range(5):
        c = random.randrange(1, n)
        x = random.randrange(2, n)
        y = x
        g = 1
        steps = 0
        while g == 1 and steps < max_steps:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            g = math.gcd(abs(x - y), n)
            steps += 1
        if 1 < g < n:
            return g

    return None


def pollard_rho(data: ChallengeData, max_steps: int = 200_000) -> tuple[bool, dict]:
    factors = []
    todo = [data.n]

    while todo:
        n = todo.pop()
        if n == 1:
            continue
        if is_probable_prime(n):
            factors.append(n)
            continue

        f = _pollard_rho_once(n, max_steps=max_steps)
        if f is None:
            return False, {}
        todo.append(f)
        todo.append(n // f)

    if len(factors) < 2:
        return False, {}

    return recover_from_factors(data, factors, f"Factored into {len(factors)} primes via Pollard's Rho")
