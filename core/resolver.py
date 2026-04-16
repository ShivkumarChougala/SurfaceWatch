import socket
from typing import List


def resolve_domain(target: str) -> List[str]:
    """
    Resolve a domain name to unique IPv4 addresses.
    """
    try:
        _, _, ip_list = socket.gethostbyname_ex(target)
        return sorted(set(ip_list))
    except socket.gaierror:
        return []
