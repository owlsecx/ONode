from __future__ import annotations

from typing import Any
import sys

# ═══════════════════════════════════════════════════════════════
# ANSI COLOR PALETTE
# ═══════════════════════════════════════════════════════════════


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    UNDER   = "\033[4m"
    BLINK   = "\033[5m"

    # Disable colours when not a TTY (e.g. piped output)
    @staticmethod
    def strip_all() -> None:
        for attr in ("RED","GREEN","YELLOW","CYAN","WHITE","BOLD",
                     "RESET","MAGENTA","BLUE","DIM","ORANGE","UNDER","BLINK"):
            setattr(C, attr, "")

if not sys.stdout.isatty():
    C.strip_all()


def color(text: Any, clr: str) -> str:
    return clr + str(text) + C.RESET
