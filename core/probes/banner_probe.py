import socket

from core.models import Endpoint, ProbeEvidence
from core.probes.base import BaseProbe


class BannerProbe(BaseProbe):
    name = "banner"

    def can_run(self, endpoint: Endpoint) -> bool:
        return endpoint.transport == "tcp"

    def run(self, endpoint: Endpoint) -> ProbeEvidence:
        try:
            with socket.create_connection((endpoint.ip, endpoint.port), timeout=3) as sock:
                sock.settimeout(3)
                try:
                    banner = sock.recv(1024)
                except socket.timeout:
                    banner = b""

                text = banner.decode(errors="ignore").strip()

                return ProbeEvidence(
                    probe=self.name,
                    success=bool(text),
                    data={"banner": text},
                )
        except Exception:
            return ProbeEvidence(
                probe=self.name,
                success=False,
                data={},
            )
