import time
from typing import Callable
from rsa_slicer.attacks import tier1, tier2, tier3
from rsa_slicer.models import ChallengeData, DiagnosisReport

AttackFunc = Callable[[ChallengeData], tuple[bool, dict]]


def build_attack_queue(data: ChallengeData) -> tuple[list[str], list[tuple[int, str, AttackFunc, str]]]:
    findings = [f"Modulus size: {data.bit_length} bits | e = {data.e}"]
    queue: list[tuple[int, str, AttackFunc, str]] = []

    if data.bit_length < 512:
        findings.append("Small modulus (< 512 bits): vulnerable to direct factorization")

    if data.dp is not None or data.dq is not None:
        findings.append("CRT exponent leak detected (dp/dq)")
        queue.append((5, "crt_leak", tier3.crt_leak, "Leaked dp/dq splits n in one GCD"))

    if len(data.e_list) >= 2 and len(data.c_list) >= 2:
        findings.append("Multiple exponents/ciphertexts on same modulus")
        queue.append((10, "common_modulus", tier3.common_modulus, "Coprime exponents on same n"))

    if 2 <= data.e <= 17 and len(data.n_list) >= data.e and len(data.c_list) >= data.e:
        findings.append(f"Broadcast scenario detected (e={data.e}, {len(data.n_list)} moduli)")
        queue.append((12, "hastad_broadcast", tier3.hastad_broadcast, "Same message sent with small e"))

    if data.c is not None and 2 <= data.e <= 17:
        findings.append(f"Small public exponent (e={data.e})")
        queue.append((15, "small_e", tier2.small_e, f"Check if m^{data.e} < n (exact root)"))

    if data.e.bit_length() > data.bit_length // 2:
        findings.append("Unusually large e: possible small private exponent d")
        w_prio = 18
    else:
        w_prio = 50
    queue.append((w_prio, "wiener", tier2.wiener, "Continued-fraction check for small d"))

    queue.append((20, "trial_division", tier1.trial_division, "Scan small prime factors < 1,000,000"))
    queue.append((30, "fermat", tier1.fermat, "Check close primes (|p - q| small)"))
    rho_prio = 25 if data.bit_length <= 256 else 40
    queue.append((rho_prio, "pollard_rho", tier1.pollard_rho, "Medium prime factor search"))

    queue.sort(key=lambda item: item[0])
    return findings, queue


def analyze(data: ChallengeData) -> DiagnosisReport:
    findings, queue = build_attack_queue(data)
    report = DiagnosisReport(target_bits=data.bit_length, findings=findings)

    t_all = time.perf_counter()
    for _, name, fn, reason in queue:
        report.tried_attacks.append(f"{name} ({reason})")
        t0 = time.perf_counter()
        ok, res = fn(data)
        ms = (time.perf_counter() - t0) * 1000.0

        if ok:
            report.success = True
            report.attack_name = name
            report.elapsed_ms = ms
            report.factors = res.get("factors", [])
            report.d = res.get("d")
            report.plaintext = res.get("plaintext")
            report.detail = res.get("detail", "")
            return report

    report.elapsed_ms = (time.perf_counter() - t_all) * 1000.0
    report.detail = "Exhausted Tier 1-3 triage queue without recovering key/plaintext."
    return report
