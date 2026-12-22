from pathlib import Path
from rsa_slicer.models import ChallengeData


def _parse_int(raw: str) -> int:
    s = raw.strip().rstrip(",").replace("_", "")
    return int(s, 0)


def parse_challenge_file(path: str | Path) -> ChallengeData:
    fp = Path(path)
    if not fp.is_file():
        raise FileNotFoundError(f"File not found: {fp}")

    vals: dict[str, int] = {}
    prefix: str | None = None

    for line in fp.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        k, v = line.split("=", 1)
        k = k.strip().lower()
        v = v.strip()

        if k in ("known_prefix", "prefix"):
            prefix = v.strip().strip('"').strip("'")
            continue

        try:
            vals[k] = _parse_int(v)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for '{k}': {v}") from exc

    n_list = [vals[k] for k in sorted(vals) if k.startswith("n") and k[1:].isdigit()]
    e_list = [vals[k] for k in sorted(vals) if k.startswith("e") and k[1:].isdigit()]
    c_list = [
        vals[k]
        for k in sorted(vals)
        if (k.startswith("c") and k[1:].isdigit()) or (k.startswith("ct") and k[2:].isdigit())
    ]

    n = vals.get("n") if "n" in vals else (n_list[0] if n_list else None)
    e = vals.get("e") if "e" in vals else (e_list[0] if e_list else None)
    c = vals.get("c", vals.get("ct", vals.get("ciphertext")))
    if c is None and c_list:
        c = c_list[0]

    if n is None or e is None:
        raise ValueError("Challenge file must include 'n' and 'e'")

    return ChallengeData(
        n=n,
        e=e,
        c=c,
        n_list=n_list,
        e_list=e_list,
        c_list=c_list,
        dp=vals.get("dp"),
        dq=vals.get("dq"),
        p_hint=vals.get("p_hint"),
        known_prefix=prefix.encode("utf-8") if prefix is not None else None,
        unknown_bytes=vals.get("unknown_bytes"),
    )
