from typing import Dict, List

import requests


def extract_title(html: str) -> str:
    """
    Extract a simple HTML title.
    """
    if not html:
        return ""

    lower_html = html.lower()
    start_tag = lower_html.find("<title>")
    end_tag = lower_html.find("</title>")

    if start_tag != -1 and end_tag != -1 and end_tag > start_tag:
        return html[start_tag + 7:end_tag].strip()

    return ""


def fetch_url_info(url: str, timeout: float = 3.0) -> Dict:
    """
    Fetch simple HTTP metadata.
    """
    try:
        response = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "SurfaceWatch/0.1"},
        )

        return {
            "url": url,
            "reachable": True,
            "status_code": response.status_code,
            "server": response.headers.get("Server", ""),
            "title": extract_title(response.text or ""),
            "final_url": response.url,
        }
    except requests.RequestException:
        return {
            "url": url,
            "reachable": False,
            "status_code": None,
            "server": "",
            "title": "",
            "final_url": "",
        }


def check_http_services(target: str, ips: List[str], port_results: Dict[str, List[int]]) -> List[Dict]:
    """
    Check basic HTTP/HTTPS services for the target domain.
    """
    results = []

    all_open_ports = set()
    for ports in port_results.values():
        all_open_ports.update(ports)

    if 80 in all_open_ports:
        results.append(fetch_url_info(f"http://{target}"))

    if 443 in all_open_ports:
        results.append(fetch_url_info(f"https://{target}"))

    if 8080 in all_open_ports:
        results.append(fetch_url_info(f"http://{target}:8080"))

    return results
