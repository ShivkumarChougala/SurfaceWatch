from typing import Dict, List

import typer
import urllib3

from core.findings import generate_findings
from core.orchestrator import run_probe_pipeline
from core.resolver import resolve_domain
from core.portscan import scan_ports
from core.writer import save_scan_result

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = typer.Typer(help="SurfaceWatch - probe-driven exposure scanner")
scan_app = typer.Typer(help="Scan operations")
app.add_typer(scan_app, name="scan")


@scan_app.command("target")
def scan_target(target: str) -> None:
    typer.echo(f"[+] Starting scan for: {target}")

    ips = resolve_domain(target)
    if not ips:
        typer.echo("[-] Could not resolve target to any IP address.")
        raise typer.Exit(code=1)

    typer.echo(f"[+] Resolved IPs: {', '.join(ips)}")

    ports_to_check = [
        21, 22, 25, 53, 80, 443
    ] ## linear for now, to test the pipeline

    port_results: Dict[str, List[int]] = {}

    for ip in ips:
        open_ports = scan_ports(ip, ports_to_check)
        port_results[ip] = open_ports
        if open_ports:
            typer.echo(f"[+] {ip} open ports: {', '.join(map(str, open_ports))}")
        else:
            typer.echo(f"[-] {ip} no target ports open")

    classified_services = run_probe_pipeline(target, port_results)
    findings = generate_findings(classified_services)

    typer.echo("\n[+] Classified Services:")
    for item in classified_services:
        typer.echo(f"    - {item.ip}:{item.port} -> {item.service} (confidence={item.confidence})")

        for ev in item.evidence:
            if ev.success:
                typer.echo(f"      [{ev.probe}] success -> {ev.data}")

    if findings:
        typer.echo("\n[+] Findings:")
        for finding in findings:
            typer.echo(
                f"    - {finding['type']} | {finding['ip']}:{finding['port']} "
                f"| service={finding['service']} | confidence={finding['confidence']}"
            )

    result = {
        "target": target,
        "ips": ips,
        "ports": port_results,
        "services": [item.to_dict() for item in classified_services],
        "findings": findings,
    }

    output_path = save_scan_result(target, result)
    typer.echo(f"\n[+] Scan complete. Results saved to: {output_path}")


if __name__ == "__main__":
    app()
