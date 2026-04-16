from abc import ABC, abstractmethod

from core.models import Endpoint, ProbeEvidence


class BaseProbe(ABC):
    name = "base"

    @abstractmethod
    def can_run(self, endpoint: Endpoint) -> bool:
        pass

    @abstractmethod
    def run(self, endpoint: Endpoint) -> ProbeEvidence:
        pass
