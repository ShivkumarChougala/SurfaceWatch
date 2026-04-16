from typing import Dict, List

import requests

from core.models import Endpoint, ProbeEvidence
from core.probes.base import BaseProbe


def extract_title(html: str) -> str:
    if not html:
        return ""

    lower_html = html.lower()
    start_tag = lower_html.find("<title>")
    end_tag = lower_html.find("</title>")

    if start_tag != -1 and end_tag != -1 and end_tag > start_tag:
        return html[start_tag + 7:end_tag].strip()

    return ""


class HTTPProbe(BaseProbe):
    name = "http"

    def can_run(self, endpoint: Endpoint) -> bool:
        return endpoint.transport == "tcp"

    def _candidate_urls(self, endpoint: Endpoint) -> List[str]:
        urls: List[str] = []

        if endpoint.host:
            urls.append(f"http://{endpoint.host}:{endpoint.port}")
            urls.append(f"https://{endpoint.host}:{endpoint.port}")

        urls.append(f"http://{endpoint.ip}:{endpoint.port}")
        urls.append(f"https://{endpoint.ip}:{endpoint.port}")

        seen = set()
        unique_urls = []
        for url in urls:
            if url not in seen:
                seen.add(url)
                unique_urls.append(url)

        return unique_urls

    def run(self, endpoint: Endpoint) -> ProbeEvidence:
        for url in self._candidate_urls(endpoint):
            try:
                response = requests.get(
                    url,
                    timeout=3,
                    allow_redirects=True,
                    headers={"User-Agent": "SurfaceWatch/0.1"},
                    verify=False,
                )

                scheme = "https" if url.startswith("https://") else "http"

                data: Dict = {
                    "scheme": scheme,
                    "url": url,
                    "status_code": response.status_code,
                    "server": response.headers.get("Server", ""),
                    "title": extract_title(response.text or ""),
                    "final_url": response.url,
                }

                return ProbeEvidence(
                    probe=self.name,
                    success=True,
                    data=data,
                )
            except requests.RequestException:
                continue

        return ProbeEvidence(
            probe=self.name,
            success=False,
            data={},
        )
