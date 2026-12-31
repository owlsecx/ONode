from __future__ import annotations

import sys
import time

from .banner import banner
from .colour_design_system import C, color
from .help_screen import show_help
from .interactive_modules import module_cidr, module_dns_resolve, module_geoip, module_http_headers, module_ip_classify, module_local_network, module_ping, module_port_scan, module_reverse_dns, module_routes_arp, module_settings, module_ssl_info, module_tcp_latency, module_traceroute, module_whois
from .ui_helpers import clear, err, now_str, pause, warn

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════


def main_menu() -> None:
    while True:
        clear()
        banner()
        print(color(f"  {now_str()}", C.DIM))
        print()

        items = [
            ("1", "DNS Resolve   ", "Hostname → A/AAAA + dig MX/NS/TXT",     C.GREEN),
            ("2", "Local Network ", "Local IP, hostname, interfaces",         C.CYAN),
            ("3", "Port Scanner  ", "TCP scan — top ports or custom range",   C.YELLOW),
            ("4", "SSL/TLS Info  ", "Certificate details + expiry",           C.MAGENTA),
            ("5", "Ping          ", "ICMP reachability + RTT stats",          C.ORANGE),
            ("6", "Reverse DNS   ", "IP → hostname PTR lookup",               C.BLUE),
            ("7", "GeoIP Lookup  ", "IP geolocation — country, ISP, ASN",    C.RED),
            ("8", "Whois         ", "Domain registration + nameservers",      C.WHITE),
            ("9", "HTTP Headers  ", "Server headers, status, redirects",      C.CYAN),
            ("T", "Traceroute    ", "Hop-by-hop path to destination",         C.MAGENTA),
            ("C", "CIDR Calc     ", "Offline subnet calculator",              C.GREEN),
            ("R", "Routes / ARP  ", "Local routing table & neighbors",        C.CYAN),
            ("L", "TCP Latency   ", "Connect-time probe (localhost-safe)",    C.YELLOW),
            ("I", "IP Classify   ", "Offline RFC1918/CGNAT/special-use",     C.ORANGE),
            ("S", "Settings      ", "Timeout, threads, output directory",     C.DIM + C.WHITE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) +
                  color("─ " + desc, C.DIM))

        print()
        print(color("  [H]", C.YELLOW) + color("  Help          ", C.WHITE) +
              color("─ Full reference, modes, output options", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 66, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)

        dispatch = {
            "0": lambda: (
                print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN)),
                sys.exit(0)
            ),
            "H": lambda: (clear(), banner(), show_help(), pause()),
            "1": lambda: (module_dns_resolve(),   pause()),
            "2": lambda: (module_local_network(), pause()),
            "3": lambda: (module_port_scan(),     pause()),
            "4": lambda: (module_ssl_info(),      pause()),
            "5": lambda: (module_ping(),          pause()),
            "6": lambda: (module_reverse_dns(),   pause()),
            "7": lambda: (module_geoip(),         pause()),
            "8": lambda: (module_whois(),         pause()),
            "9": lambda: (module_http_headers(),  pause()),
            "T": lambda: (module_traceroute(),    pause()),
            "C": lambda: (module_cidr(),          pause()),
            "R": lambda: (module_routes_arp(),    pause()),
            "L": lambda: (module_tcp_latency(),   pause()),
            "I": lambda: (module_ip_classify(),   pause()),
            "S": lambda: (module_settings(),      pause()),
        }

        action = dispatch.get(choice)
        if action:
            try:
                action()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
                pause()
        else:
            err("Invalid option.")
            time.sleep(0.8)
