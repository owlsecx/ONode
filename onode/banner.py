from __future__ import annotations

from .colour_design_system import C, color
from .identity import VERSION

# ═══════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════


def banner() -> None:
    print(color(r"""
  ██████╗ ███╗   ██╗ ██████╗ ██████╗ ███████╗
 ██╔═══██╗████╗  ██║██╔═══██╗██╔══██╗██╔════╝
 ██║   ██║██╔██╗ ██║██║   ██║██║  ██║█████╗
 ██║   ██║██║╚██╗██║██║   ██║██║  ██║██╔══╝
 ╚██████╔╝██║ ╚████║╚██████╔╝██████╔╝███████╗
  ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚═════╝ ╚══════╝
""", C.CYAN))
    tagline = "DNS · Ports · SSL · Ping · GeoIP · Whois · HTTP · Trace · CIDR · Routes"
    print(color("       Owl Network Diagnostic Suite  ", C.BOLD + C.MAGENTA) +
          color("v" + VERSION, C.YELLOW))
    print(color(f"       {tagline}", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM) + color("owlsec.org", C.CYAN))
    print(color("─" * 66, C.CYAN))
    print()
