import socket
import ssl

from core.models import Endpoint, ProbeEvidence
from core.probes.base import BaseProbe


class TLSProbe(BaseProbe):
    name = "tls"

    def can_run(self, endpoint: Endpoint) -> bool:
        return endpoint.transport == "tcp"

    def run(self, endpoint: Endpoint) -> ProbeEvidence:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        server_name = endpoint.host if endpoint.host else endpoint.ip

        try:
            with socket.create_connection((endpoint.ip, endpoint.port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=server_name) as tls_sock:
                    cert = tls_sock.getpeercert()
                    cipher = tls_sock.cipher()

                    return ProbeEvidence(
                        probe=self.name,
                        success=True,
                        data={
                            "tls_version": tls_sock.version(),
                            "cipher": cipher[0] if cipher else "",
                            "cert_subject": str(cert.get("subject", "")),
                            "cert_issuer": str(cert.get("issuer", "")),
                            "server_name": server_name,
                        },
                    )
        except Exception:
            return ProbeEvidence(
                probe=self.name,
                success=False,
                data={},
            )
