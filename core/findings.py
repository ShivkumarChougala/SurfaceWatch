from typing import Any, Dict, List

from core.models import ClassifiedService, ProbeEvidence


def get_evidence(service: ClassifiedService, probe_name: str) -> ProbeEvidence | None:
    for item in service.evidence:
        if item.probe == probe_name and item.success:
            return item
    return None


def generate_findings(services: List[ClassifiedService]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    for service in services:
        http_ev = get_evidence(service, "http")
        tls_ev = get_evidence(service, "tls")
        banner_ev = get_evidence(service, "banner")

        if service.service in {"http", "https"}:
            findings.append(
                {
                    "type": "web_service_exposed",
                    "ip": service.ip,
                    "port": service.port,
                    "service": service.service,
                    "confidence": service.confidence,
                    "title": http_ev.data.get("title", "") if http_ev else "",
                    "server": http_ev.data.get("server", "") if http_ev else "",
                    "url": http_ev.data.get("final_url", "") if http_ev else "",
                    "note": "Public web service detected.",
                }
            )

        elif service.service == "tls":
            findings.append(
                {
                    "type": "tls_service_detected",
                    "ip": service.ip,
                    "port": service.port,
                    "service": service.service,
                    "confidence": service.confidence,
                    "tls_version": tls_ev.data.get("tls_version", "") if tls_ev else "",
                    "cipher": tls_ev.data.get("cipher", "") if tls_ev else "",
                    "note": "TLS-enabled service detected.",
                }
            )

        elif service.service == "ssh":
            findings.append(
                {
                    "type": "ssh_service_detected",
                    "ip": service.ip,
                    "port": service.port,
                    "service": service.service,
                    "confidence": service.confidence,
                    "banner": banner_ev.data.get("banner", "") if banner_ev else "",
                    "note": "SSH service detected on a reachable endpoint.",
                }
            )

        elif service.service == "smtp":
            findings.append(
                {
                    "type": "smtp_service_detected",
                    "ip": service.ip,
                    "port": service.port,
                    "service": service.service,
                    "confidence": service.confidence,
                    "banner": banner_ev.data.get("banner", "") if banner_ev else "",
                    "note": "SMTP service detected on a reachable endpoint.",
                }
            )

        elif service.service == "unknown-tcp":
            findings.append(
                {
                    "type": "unknown_tcp_service_exposed",
                    "ip": service.ip,
                    "port": service.port,
                    "service": service.service,
                    "confidence": service.confidence,
                    "note": "Reachable TCP service could not be classified.",
                }
            )

    return findings
