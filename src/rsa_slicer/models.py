from dataclasses import dataclass, field


@dataclass
class ChallengeData:
    n: int
    e: int
    c: int | None = None
    n_list: list[int] = field(default_factory=list)
    e_list: list[int] = field(default_factory=list)
    c_list: list[int] = field(default_factory=list)
    dp: int | None = None
    dq: int | None = None
    p_hint: int | None = None
    known_prefix: bytes | None = None
    unknown_bytes: int | None = None

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()


@dataclass
class DiagnosisReport:
    target_bits: int
    findings: list[str] = field(default_factory=list)
    tried_attacks: list[str] = field(default_factory=list)
    success: bool = False
    attack_name: str = ""
    elapsed_ms: float = 0.0
    factors: list[int] = field(default_factory=list)
    d: int | None = None
    plaintext: bytes | None = None
    detail: str = ""
EOFcat << 'EOF' > ~/rsa-slicer/src/rsa_slicer/models.py
from dataclasses import dataclass, field


@dataclass
class ChallengeData:
    n: int
    e: int
    c: int | None = None
    n_list: list[int] = field(default_factory=list)
    e_list: list[int] = field(default_factory=list)
    c_list: list[int] = field(default_factory=list)
    dp: int | None = None
    dq: int | None = None
    p_hint: int | None = None
    known_prefix: bytes | None = None
    unknown_bytes: int | None = None

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()


@dataclass
class DiagnosisReport:
    target_bits: int
    findings: list[str] = field(default_factory=list)
    tried_attacks: list[str] = field(default_factory=list)
    success: bool = False
    attack_name: str = ""
    elapsed_ms: float = 0.0
    factors: list[int] = field(default_factory=list)
    d: int | None = None
    plaintext: bytes | None = None
    detail: str = ""
