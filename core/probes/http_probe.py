from typing import Dict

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

    def run(self, endpoint: Endpoint) -> ProbeEvidence:
        schemes = ["http", "https"]

        for scheme in schemes:
            url = f"{scheme}://{endpoint.ip}:{endpoint.port}"
            try:
                response = requests.get(
                    url,
                    timeout=3,
                    allow_redirects=True,
                    headers={"User-Agent": "SurfaceWatch/0.1"},
                    verify=False,
                )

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
