from typing import List

from core.models import ClassifiedService, Endpoint, ProbeEvidence


def classify_endpoint(endpoint: Endpoint, evidence: List[ProbeEvidence]) -> ClassifiedService:
    service = "unknown"
    confidence = "low"

    http_evidence = next((e for e in evidence if e.probe == "http" and e.success), None)
    tls_evidence = next((e for e in evidence if e.probe == "tls" and e.success), None)
    banner_evidence = next((e for e in evidence if e.probe == "banner" and e.success), None)

    if http_evidence:
        scheme = http_evidence.data.get("scheme")
        if scheme == "https":
            service = "https"
            confidence = "high"
        elif scheme == "http":
            service = "http"
            confidence = "high"

    elif tls_evidence:
        service = "tls"
        confidence = "medium"

    elif banner_evidence:
        banner = banner_evidence.data.get("banner", "").lower()
        if "ssh" in banner:
            service = "ssh"
            confidence = "high"
        elif "smtp" in banner:
            service = "smtp"
            confidence = "medium"
        else:
            service = "unknown-tcp"
            confidence = "low"

    return ClassifiedService(
        ip=endpoint.ip,
        port=endpoint.port,
        service=service,
        confidence=confidence,
        evidence=evidence,
    )
