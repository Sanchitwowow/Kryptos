import argparse
from rsa_slicer.engine import analyze
from rsa_slicer.parser import parse_challenge_file


def _format_plaintext(pt: bytes | None) -> str:
    if pt is None:
        return "(no ciphertext provided)"
    try:
        return pt.decode("utf-8")
    except UnicodeDecodeError:
        return f"0x{pt.hex()}"


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="rsa-slicer",
        description="Automated RSA Cryptanalysis Toolkit (Kryptos)",
    )
    parser.add_argument("file", help="Path to challenge .txt file")
    parser.add_argument("--show-factors", action="store_true", help="Print recovered prime factors and d")
    args = parser.parse_args()

    try:
        data = parse_challenge_file(args.file)
    except Exception as exc:
        print(f"[-] Failed to parse challenge file: {exc}")
        return 1

    print(f"[*] Target: {args.file} ({data.bit_length}-bit modulus)")
    report = analyze(data)

    for finding in report.findings:
        print(f"    - {finding}")

    print("[*] Triage Queue Executed:")
    for idx, entry in enumerate(report.tried_attacks, start=1):
        print(f"    {idx}. {entry}")

    if not report.success:
        print(f"\n[-] {report.detail} ({report.elapsed_ms:.2f} ms)")
        return 1

    print(f"\n[+] CRACKED via {report.attack_name} in {report.elapsed_ms:.2f} ms")
    print(f"[+] Detail   : {report.detail}")
    print(f"[+] Plaintext: {_format_plaintext(report.plaintext)}")

    if args.show_factors:
        if report.factors:
            for i, p in enumerate(report.factors, start=1):
                print(f"    p{i} = {p}")
        if report.d is not None:
            print(f"    d  = {report.d}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
