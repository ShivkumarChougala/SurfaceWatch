import socket
from typing import List


def is_port_open(ip: str, port: int, timeout: float = 1.0) -> bool:
    """
    Check whether a TCP port is open.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_ports(ip: str, ports: List[int]) -> List[int]:
    """
    Scan a small list of ports on a single IP.
    """
    open_ports = []
    for port in ports:
        if is_port_open(ip, port):
            open_ports.append(port)
    return open_ports
