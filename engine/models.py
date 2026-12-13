from dataclasses import dataclass, asdict


@dataclass
class Evidence:
    """One explainable check. Mirrors the Evidence type in web/lib/types.ts."""
    id: str
    label: str
    status: str  # pass | warn | fail | info
    weight: int  # points added to the 0-100 risk score (0 when passed)
    detail: str

    def to_dict(self):
        return asdict(self)


def passed(id, label, detail):
    return Evidence(id, label, "pass", 0, detail)


def info(id, label, detail):
    return Evidence(id, label, "info", 0, detail)
