from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
import argparse
import sys

from .colour_design_system import C
from .config import _CFG
from .core_functions import _clean_host, cidr_analyze, classify_ip, dns_resolve, geoip_lookup, get_local_network, http_headers, local_routes_arp, parse_ports, ping_host, port_scan, resolve_target, reverse_dns, ssl_info, tcp_latency, traceroute, whois_lookup
from .identity import TOOL, VERSION
from .output_save import FORMATS, save_file, to_json

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TOOL,
        description=f"{TOOL} v{VERSION} — Owl Network Diagnostic Suite (ORecon)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Interactive menu launches when no action flag is given. Several actions can be\n"
               "combined into one report. Exit status: 0 = all worked, 1 = one failed, 2 = wrong use.",
    )
    p.add_argument("--dns", metavar="HOST", help="Resolve hostname (A/AAAA + dig records)")
    p.add_argument("--scan", metavar="HOST", help="TCP port scan target (use with --ports)")
    p.add_argument("--ports", default="22,80,443,8080", help="Ports for --scan, e.g. 22,80,8000-8100 (default: 22,80,443,8080)")
    p.add_argument("--ssl", metavar="HOST", help="SSL/TLS certificate info")
    p.add_argument("--ping", metavar="HOST", help="ICMP ping")
    p.add_argument("--rdns", metavar="IP", help="Reverse DNS / PTR")
    p.add_argument("--geoip", metavar="IP", nargs="?", const="me", help="Location of an address (without one: your public IP)")
    p.add_argument("--whois", metavar="DOMAIN", help="Domain registration (WHOIS, else RDAP)")
    p.add_argument("--headers", metavar="URL", help="HTTP status, redirects and headers")
    p.add_argument("--trace", metavar="HOST", help="Traceroute")
    p.add_argument("--local", action="store_true", help="Show local network info")
    p.add_argument("--cidr", metavar="CIDR", help="Offline CIDR/subnet calculator")
    p.add_argument("--routes", action="store_true", help="Show local routes & ARP/neigh")
    p.add_argument("--latency", metavar="HOST", help="TCP connect latency probe")
    p.add_argument("--port", type=int, help="Port for --latency / --ssl (default 80 / 443)")
    p.add_argument("--classify", metavar="IP", help="Offline IP classification")
    p.add_argument("--timeout", type=float, metavar="SEC", help=f"Network timeout (default {_CFG.timeout})")
    p.add_argument("--threads", type=int, metavar="N", help=f"Parallel connections for --scan (default {_CFG.scan_threads})")
    p.add_argument("--json-out", metavar="FILE", help="Write JSON result to file")
    p.add_argument("-o", "--output", metavar="FILE", help="Write a report; its name decides: .html .json .csv .txt")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colours")
    p.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return p


def _cli_scan(host: str, ports: List[int]) -> Dict[str, Any]:
    data: Dict[str, Any] = {"host": host, "checked": len(ports), "open_count": 0, "open_ports": [], "error": None}
    try:
        data["ip"] = resolve_target(_clean_host(host))[1]
    except OSError as e:
        return {**data, "checked": 0, "error": f"resolve: {e}"}
    data["open_ports"] = port_scan(data["ip"], ports, _CFG.timeout, _CFG.scan_threads)
    data["open_count"] = len(data["open_ports"])
    return data


def cli_actions(args: argparse.Namespace, ports: List[int]) -> List[Tuple[str, Callable[[], Dict[str, Any]]]]:
    """The requested checks as (title, function)."""
    wanted = [
        ("DNS", args.dns, lambda: dns_resolve(_clean_host(args.dns), _CFG.timeout)),
        ("Port scan", args.scan, lambda: _cli_scan(args.scan, ports)),
        ("TLS certificate", args.ssl, lambda: ssl_info(_clean_host(args.ssl), args.port or 443, _CFG.timeout * 2.5)),
        ("Ping", args.ping, lambda: ping_host(args.ping, _CFG.ping_count)),
        ("Reverse DNS", args.rdns, lambda: reverse_dns(args.rdns)),
        ("GeoIP", args.geoip, lambda: geoip_lookup(args.geoip, _CFG.timeout * 3)),
        ("WHOIS", args.whois, lambda: whois_lookup(args.whois, _CFG.timeout * 5)),
        ("HTTP headers", args.headers, lambda: http_headers(args.headers, _CFG.timeout * 4)),
        ("Traceroute", args.trace, lambda: traceroute(args.trace, _CFG.trace_hops)),
        ("Local network", args.local, get_local_network),
        ("CIDR", args.cidr, lambda: cidr_analyze(args.cidr)),
        ("Routes", args.routes, local_routes_arp),
        ("TCP latency", args.latency, lambda: tcp_latency(args.latency, args.port or 80, 5, _CFG.timeout)),
        ("IP class", args.classify, lambda: classify_ip(args.classify)),
    ]
    return [(title, fn) for title, value, fn in wanted if value]


def cli_main(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run the requested checks; -1 when none was asked for."""
    if args.no_color:
        C.strip_all()
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.timeout is not None:
        if not 0.1 <= args.timeout <= 60:
            parser.error("--timeout must be between 0.1 and 60")
        _CFG.timeout = args.timeout
    if args.threads is not None:
        if not 1 <= args.threads <= 500:
            parser.error("--threads must be between 1 and 500")
        _CFG.scan_threads = args.threads
    if args.output and Path(args.output).suffix.lower()[1:] not in FORMATS:
        parser.error("--output needs a name ending in .html, .json, .csv or .txt")
    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        parser.error(str(e))
    actions = cli_actions(args, ports)
    if not actions:
        if args.output or args.json_out:
            parser.error("nothing to save: no action given")
        return -1
    sections = {title: fn() for title, fn in actions}
    saved = True
    if args.json_out:
        try:
            Path(args.json_out).write_text(to_json(sections), encoding="utf-8")
            print(f"Wrote {args.json_out}")
        except OSError as e:
            print(f"[✘] Save failed: {e}", file=sys.stderr)
            saved = False
    if args.output:
        saved = save_file(Path(args.output).expanduser(), sections) and saved
    if not args.json_out and not args.output:
        print(to_json(sections), end="")
    failed = {t: d["error"] for t, d in sections.items()
              if d.get("error") and not (d.get("ips") or d.get("aaaa"))}
    if args.json_out or args.output:
        for title, reason in failed.items():
            print(f"[✘] {title}: {reason}", file=sys.stderr)
    return 1 if failed or not saved else 0
