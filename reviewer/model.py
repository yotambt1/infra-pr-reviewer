from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str
    fix: str
    source: str = "rule"  # "rule" (deterministic) or "ai" (found by the model)
    explanation: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def line_of(text: str, needle: str, start: int = 0) -> int:
    """1-based line of the first occurrence of needle at/after char offset start (1 if not found)."""
    i = text.find(needle, start)
    return 1 if i < 0 else text.count("\n", 0, i) + 1
