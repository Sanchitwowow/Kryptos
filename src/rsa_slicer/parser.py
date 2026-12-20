from pathlib import Path
from rsa_slicer.models import ChallengeData


def _parse_int(raw: str) -> int:
    cleaned = raw.strip().strip(",").replace("_", "")
    return int(cleaned, 0)


def parse_challenge_file(path: str | Path) -> ChallengeData:
    """Safely parse key=value lines from a .txt file into ChallengeData."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Challenge file not found: {file_path}")

    values: dict[str, int] = {}
    raw_strings: dict[str, str] = {}

    for line in file_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().lower()
        val = val.strip()

        if key in ("known_prefix", "prefix"):
            raw_strings[key] = val.strip("\"'")
            continue

        try:
            values[key] = _parse_int(val)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for '{key}': {val}") from exc

    # Gather numbered keys (n1, n2, ..., e1, e2, ..., c1/ct1, ...)
    n_list = [values[k] for k in sorted(values) if k.startswith("n") and k[1:].isdigit()]
    e_list = [values[k] for k in sorted(values) if k.startswith("e") and k[1:].isdigit()]
    c_list = [
        values[k]
        for k in sorted(values)
        if (k.startswith("ct") and k[2:].isdigit()) or (k.startswith("c") and k[1:].isdigit())
    ]

    n = values.get("n") or (n_list[0] if n_list else None)
    e = values.get("e") or (e_list[0] if e_list else None)
    c = values.get("c") or values.get("ct") or values.get("ciphertext") or (c_list[0] if c_list else None)

    if n is None or e is None:
        raise ValueError("Challenge file must contain at least 'n' and 'e'")

    prefix_str = raw_strings.get("known_prefix") or raw_strings.get("prefix")
    return ChallengeData(
        n=n,
        e=e,
        c=c,
        n_list=n_list,
        e_list=e_list,
        c_list=c_list,
        dp=values.get("dp"),
        dq=values.get("dq"),
        p_hint=values.get("p_hint"),
        known_prefix=prefix_str.encode("utf-8") if prefix_str else None,
        unknown_bytes=values.get("unknown_bytes"),
    )
