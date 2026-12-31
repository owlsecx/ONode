from __future__ import annotations

from typing import Tuple
import re
import textwrap

from .colour_design_system import C, color
from .identity import VERSION

# ═══════════════════════════════════════════════════════════════
# HELP
# ═══════════════════════════════════════════════════════════════


def show_help() -> None:
    W = 70  # box inner width

    def hline(ch="═") -> str:
        return color("╠" + ch * W + "╣", C.CYAN)

    def box_top() -> str:
        return color("╔" + "═" * W + "╗", C.CYAN)

    def box_bot() -> str:
        return color("╚" + "═" * W + "╝", C.CYAN)

    def bar(left: str = "║", right: str = "║") -> Tuple[str, str]:
        return color(left, C.CYAN), color(right, C.CYAN)

    def center_row(text: str) -> None:
        plain = re.sub(r'\033\[[0-9;]*m', '', text)
        pad   = W - len(plain)
        l, r  = bar()
        print(l + text + " " * max(pad, 0) + r)

    def blank_row() -> None:
        l, r = bar()
        print(l + " " * W + r)

    def section_row(title: str) -> None:
        label = f"  ╴╴╴  {title}  ╶╶╶"
        plain = re.sub(r'\033\[[0-9;]*m', '', label)
        pad   = W - len(plain)
        l, r  = bar()
        print(l + color(label, C.BOLD + C.YELLOW) + " " * max(pad, 0) + r)

    def item_row(bullet: str, label: str, desc: str, bclr: str = C.GREEN) -> None:
        b_col  = color(f"  {bullet}", bclr)
        l_col  = color(f" {label:<20}", C.WHITE)
        d_col  = color(desc, C.DIM)
        raw    = f"  {bullet} {label:<20}{desc}"
        pad    = W - len(raw)
        l, r   = bar()
        print(l + b_col + l_col + d_col + " " * max(pad, 0) + r)

    def note_row(text: str, indent: int = 4) -> None:
        prefix = " " * indent + color("→ ", C.CYAN)
        plain  = " " * indent + "→  " + text
        pad    = W - len(plain)
        l, r   = bar()
        print(l + prefix + color(text, C.DIM) + " " * max(pad, 0) + r)

    print()
    print(box_top())
    center_row(color("  ╔══════════════════════════════════════════╗  ", C.CYAN))
    center_row(color("  ║   ONode — Owl Network Diagnostic Suite   ║  ", C.BOLD + C.WHITE))
    center_row(color(f"  ║{'Help & Reference  ·  v' + VERSION:^42}║  ", C.DIM + C.WHITE))
    center_row(color("  ╚══════════════════════════════════════════╝  ", C.CYAN))
    blank_row()

    # ── DESCRIPTION ──────────────────────────────────────────────────────
    print(hline())
    section_row("OVERVIEW")
    blank_row()
    for line in textwrap.wrap(
        "ONode is a self-contained network reconnaissance and diagnostic "
        "suite built entirely on the Python standard library. It is "
        "designed to run as a first-class utility inside a Debian-based "
        "operating system, requiring zero external dependencies.",
        width=W - 4
    ):
        note_row(line)
    blank_row()

    # ── MODES ─────────────────────────────────────────────────────────────
    print(hline())
    section_row("INTERACTIVE MODES")
    blank_row()
    modes = [
        ("[1]", "DNS Resolve",       "Hostname → IPs + aliases + canonical",  C.GREEN),
        ("[2]", "Local Network",     "Local IP, hostname, all interfaces",     C.CYAN),
        ("[3]", "Port Scanner",      "TCP connect scan — top-N or custom",     C.YELLOW),
        ("[4]", "SSL/TLS Info",      "Certificate details, expiry, ciphers",   C.MAGENTA),
        ("[5]", "Ping",              "ICMP reachability + RTT statistics",     C.ORANGE),
        ("[6]", "Reverse DNS",       "IP → hostname via PTR record",           C.BLUE),
        ("[7]", "GeoIP Lookup",      "IP geolocation (country, ISP, ASN)",     C.RED),
        ("[8]", "Whois",             "Domain registration & nameservers",      C.WHITE),
        ("[9]", "HTTP Headers",      "Server headers, redirects, status code", C.CYAN),
        ("[T]", "Traceroute",        "Hop-by-hop path to destination",         C.MAGENTA),
        ("[C]", "CIDR Calc",         "Offline subnet calculator",              C.GREEN),
        ("[R]", "Routes / ARP",      "Local routing table & neighbours",       C.CYAN),
        ("[L]", "TCP Latency",       "Connect-time probe",                     C.YELLOW),
        ("[I]", "IP Classify",       "RFC1918, CGNAT and special-use ranges",  C.ORANGE),
        ("[S]", "Settings",          "Timeout, threads, output directory",     C.DIM + C.WHITE),
    ]
    for num, name, desc, clr in modes:
        item_row(num, name, desc, clr)
    blank_row()

    # ── PORT SCANNER ──────────────────────────────────────────────────────
    print(hline())
    section_row("PORT SCANNER — DETAILS")
    blank_row()
    note_row("Top-N mode     — scans the most common service ports")
    note_row("Custom ports   — ranges and lists  (e.g. 22,80,8000-8100)")
    note_row("Single port    — verify one specific port quickly")
    note_row("Banner grab    — attempts to read the service greeting")
    note_row("Thread control — adjustable concurrency (default 50)")
    blank_row()

    # ── OUTPUT / STORAGE ──────────────────────────────────────────────────
    print(hline())
    section_row("OUTPUT & STORAGE")
    blank_row()
    note_row("After every scan you are prompted to choose a save format:")
    blank_row()
    item_row("[1]", "JSON",        "Full structured report  (onode_<ts>.json)",  C.GREEN)
    item_row("[2]", "Plain text",  "Human-readable summary  (onode_<ts>.txt)",   C.CYAN)
    item_row("[3]", "CSV",         "Tabular data            (onode_<ts>.csv)",   C.YELLOW)
    item_row("[4]", "All formats", "Saves JSON + TXT + CSV + HTML at once",      C.MAGENTA)
    item_row("[5]", "HTML",        "One self-contained page (onode_<ts>.html)",  C.BLUE)
    item_row("[0]", "Skip",        "Do not save this result",                    C.DIM)
    blank_row()
    note_row("Output directory is configurable in [S] Settings.")
    note_row("Default directory: ./onode_results/")
    blank_row()

    # ── TRACEROUTE ────────────────────────────────────────────────────────
    print(hline())
    section_row("TRACEROUTE — DETAILS")
    blank_row()
    note_row("Uses the system traceroute / tracert command")
    note_row("Shows each hop's RTT and hostname; silent hops as *")
    note_row("Max hops and timeout are configurable in Settings")
    blank_row()

    # ── TIPS ──────────────────────────────────────────────────────────────
    print(hline())
    section_row("TIPS & NOTES")
    blank_row()
    note_row("GeoIP asks ipapi.co, and ipwho.is when that one fails")
    note_row("Whois asks the registry (TCP port 43), else RDAP over HTTPS")
    note_row("CTRL+C at any prompt returns safely to the main menu")
    note_row("All scans can be cancelled mid-flight with CTRL+C")
    blank_row()

    print(box_bot())
    print()
