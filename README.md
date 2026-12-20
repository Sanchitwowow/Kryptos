# rsa-slicer (Kryptos)

Minimal Dependancy Automated Cryptanalysis toolkit written in python without external modules.

## Features
- **Pure-Python RSA Core (`rsa_core.py`):** Extended GCD, modular inverse, exact integer roots, Miller–Rabin primality testing, safe & intentionally weak key generators, and raw encrypt/decrypt/sign/verify helpers.
- **Safe Challenge Parser (`parser.py`):** Line-by-line `key = value` parser supporting decimal and `0x` hex integers with no `eval()` or code execution risk.
- **Heuristic Triage Engine (`engine.py`):** Ranks attacks from fastest/most specific to slowest/most general using a sorted priority queue.
- **Tier 1–3 Attack Suite:**
  - **Tier 1 (`tier1.py`):** Trial Division, Fermat's Factorization (close primes), Pollard's Rho.
  - **Tier 2 (`tier2.py`):** Small Public Exponent (`m^e < n`), Wiener's Attack (continued fractions from scratch).
  - **Tier 3 (`tier3.py`):** Common Modulus, Håstad's Broadcast Attack (CRT + integer root), CRT `dp`/`dq` leak.

## Usage
```bash
PYTHONPATH=src python3 -m rsa_slicer examples/fermat.txt --show-factors


