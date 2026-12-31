from __future__ import annotations

import sys
import traceback

from .cli_mode import build_argparser, cli_main
from .colour_design_system import C, color
from .interrupt import single_interrupt
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    single_interrupt()
    parser = build_argparser()
    args = parser.parse_args()
    try:
        code = cli_main(args, parser)
        if code != -1:
            sys.exit(code)
        main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW))
        sys.exit(130)
    except Exception as exc:
        print(color(f"\n  [✘] Fatal error: {exc}", C.RED))
        traceback.print_exc()
        sys.exit(1)
