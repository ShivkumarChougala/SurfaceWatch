from typing import Dict, List

from core.classifier import classify_endpoint
from core.endpoints import build_endpoints
from core.models import ClassifiedService, Endpoint, ProbeEvidence
from core.probes import PROBE_REGISTRY


def run_probe_pipeline(host: str, port_results: Dict[str, List[int]]) -> List[ClassifiedService]:
    endpoints: List[Endpoint] = build_endpoints(port_results, host=host)
    classified_services: List[ClassifiedService] = []

    for endpoint in endpoints:
        evidence: List[ProbeEvidence] = []

        for probe in PROBE_REGISTRY:
            if probe.can_run(endpoint):
                result = probe.run(endpoint)
                evidence.append(result)

        classified = classify_endpoint(endpoint, evidence)
        classified_services.append(classified)

    return classified_services
