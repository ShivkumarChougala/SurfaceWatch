from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Endpoint:
    ip: str
    port: int
    transport: str = "tcp"
    host: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeEvidence:
    probe: str
    success: bool
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ClassifiedService:
    ip: str
    port: int
    service: str
    confidence: str
    evidence: List[ProbeEvidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "port": self.port,
            "service": self.service,
            "confidence": self.confidence,
            "evidence": [item.to_dict() for item in self.evidence],
        }
