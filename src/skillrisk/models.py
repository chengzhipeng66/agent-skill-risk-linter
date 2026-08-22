from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Dict


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    path: str
    line: int
    column: int
    snippet: str

    @property
    def fingerprint(self) -> str:
        stable = f"{self.rule_id}\0{self.path}\0{self.line}\0{self.snippet.strip()}"
        return sha256(stable.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, object]:
        result = asdict(self)
        result["fingerprint"] = self.fingerprint
        return result


@dataclass(frozen=True)
class ScanStats:
    files_seen: int
    files_scanned: int
    files_skipped: int
    bytes_scanned: int

    def to_dict(self) -> Dict[str, int]:
        return asdict(self)

