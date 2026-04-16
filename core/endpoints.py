from typing import Dict, List

from core.models import Endpoint


def build_endpoints(port_results: Dict[str, List[int]]) -> List[Endpoint]:
    """
    Convert raw port scan results into endpoint objects.
    """
    endpoints: List[Endpoint] = []

    for ip, ports in port_results.items():
        for port in ports:
            endpoints.append(
                Endpoint(
                    ip=ip,
                    port=port,
                    transport="tcp",
                )
            )

    return endpoints
