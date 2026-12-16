from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional
import argparse
import json

from .colour_design_system import C
from .config import _CFG
from .core_functions import cidr_analyze, classify_ip, dns_resolve, get_local_network, local_routes_arp, ping_host, port_scan, reverse_dns, ssl_info, tcp_latency
from .ui_helpers import ok

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ONode",
        description="ONode v1.0 — Owl Network Diagnostic Suite (ORecon)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Interactive menu launches when no action flag is given.",
    )
    p.add_argument("--dns", metavar="HOST", help="Resolve hostname (A/AAAA + dig records)")
    p.add_argument("--scan", metavar="HOST", help="TCP port scan target (use with --ports)")
    p.add_argument("--ports", default="22,80,443,8080", help="Ports for --scan (default: 22,80,443,8080)")
    p.add_argument("--ssl", metavar="HOST", help="SSL/TLS certificate info")
    p.add_argument("--ping", metavar="HOST", help="ICMP ping")
    p.add_argument("--rdns", metavar="IP", help="Reverse DNS / PTR")
    p.add_argument("--local", action="store_true", help="Show local network info")
    p.add_argument("--cidr", metavar="CIDR", help="Offline CIDR/subnet calculator")
    p.add_argument("--routes", action="store_true", help="Show local routes & ARP/neigh")
    p.add_argument("--latency", metavar="HOST", help="TCP connect latency probe")
    p.add_argument("--port", type=int, default=80, help="Port for --latency / --ssl (default 80/443)")
    p.add_argument("--classify", metavar="IP", help="Offline IP classification")
    p.add_argument("--json-out", metavar="FILE", help="Write JSON result to file")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colours")
    return p


def _cli_dump(data: Dict[str, Any], json_out: Optional[str]) -> int:
    import pprint
    if json_out:
        Path(json_out).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        ok(f"Wrote {json_out}")
    else:
        print(json.dumps(data, indent=2, default=str))
    return 0 if not data.get("error") else 1


def cli_main(args: argparse.Namespace) -> int:
    if args.no_color:
        C.strip_all()
    if args.dns:
        return _cli_dump(dns_resolve(args.dns, _CFG.timeout), args.json_out)
    if args.scan:
        ports = []
        for part in args.ports.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                ports.extend(range(int(a), int(b) + 1))
            elif part.isdigit():
                ports.append(int(part))
        open_ports = port_scan(args.scan, ports, _CFG.timeout, _CFG.scan_threads)
        data = {
            "host": args.scan,
            "checked": len(ports),
            "open_count": len(open_ports),
            "open_ports": open_ports,
            "error": None,
        }
        return _cli_dump(data, args.json_out)
    if args.ssl:
        port = args.port if args.port != 80 else 443
        return _cli_dump(ssl_info(args.ssl, port, _CFG.timeout), args.json_out)
    if args.ping:
        return _cli_dump(ping_host(args.ping, _CFG.ping_count), args.json_out)
    if args.rdns:
        return _cli_dump(reverse_dns(args.rdns), args.json_out)
    if args.local:
        return _cli_dump(get_local_network(), args.json_out)
    if args.cidr:
        return _cli_dump(cidr_analyze(args.cidr), args.json_out)
    if args.routes:
        return _cli_dump(local_routes_arp(), args.json_out)
    if args.latency:
        return _cli_dump(tcp_latency(args.latency, args.port, 5, _CFG.timeout), args.json_out)
    if args.classify:
        return _cli_dump(classify_ip(args.classify), args.json_out)
    return -1  # no CLI action → interactive
