import math
import random

SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def egcd(a: int, b: int) -> tuple[int, int, int]:
    x0, x1 = 1, 0
    y0, y1 = 0, 1
    while b != 0:
        q = a // b
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("Modular inverse does not exist")
    return x % m


def iroot(n: int, k: int) -> tuple[int, bool]:
    if n < 0:
        raise ValueError("Negative root")
    if n == 0:
        return 0, True
    if k == 1:
        return n, True
    if k == 2:
        r = math.isqrt(n)
        return r, r * r == n

    hi = 1
    while hi ** k <= n:
        hi <<= 1
    lo = hi >> 1

    while lo + 1 < hi:
        mid = (lo + hi) // 2
        p = mid ** k
        if p == n:
            return mid, True
        if p < n:
            lo = mid
        else:
            hi = mid

    return lo, lo ** k == n


def is_probable_prime(n: int, rounds: int = 25) -> bool:
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def gen_prime(bits: int) -> int:
    while True:
        cand = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(cand):
            return cand


def gen_rsa_key(bits: int = 512, e: int = 65537) -> dict[str, int]:
    half = bits // 2
    while True:
        p = gen_prime(half)
        q = gen_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = modinv(e, phi)
            return {"n": p * q, "e": e, "d": d, "p": p, "q": q}


def gen_weak_fermat_key(bits: int = 512, e: int = 65537) -> dict[str, int]:
    half = bits // 2
    while True:
        p = gen_prime(half)
        q = p + random.randrange(2, 1000, 2)
        while not is_probable_prime(q):
            q += 2
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = modinv(e, phi)
            return {"n": p * q, "e": e, "d": d, "p": p, "q": q}


def gen_weak_wiener_key(bits: int = 512) -> dict[str, int]:
    half = bits // 2
    while True:
        p = gen_prime(half)
        q = gen_prime(bits - half)
        if p == q:
            continue
        if p < q:
            p, q = q, p
        if p >= 2 * q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        d_max = iroot(n, 4)[0] // 4
        if d_max < 17:
            continue
        while True:
            d = random.randrange(17, d_max) | 1
            if math.gcd(d, phi) == 1:
                e = modinv(d, phi)
                return {"n": n, "e": e, "d": d, "p": p, "q": q}


def bytes_to_int(data: bytes) -> int:
    return int.from_bytes(data, "big")


def int_to_bytes(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    size = (n.bit_length() + 7) // 8
    return n.to_bytes(size, "big")


def encrypt_int(m: int, e: int, n: int) -> int:
    if not (0 <= m < n):
        raise ValueError("Message out of range")
    return pow(m, e, n)


def decrypt_int(c: int, d: int, n: int) -> int:
    return pow(c, d, n)


def sign_int(m: int, d: int, n: int) -> int:
    return pow(m, d, n)


def verify_int(m: int, sig: int, e: int, n: int) -> bool:
    return pow(sig, e, n) == m % n
