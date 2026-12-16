# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#   ENTRY POINT
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
import sys

from .colour_design_system import C, color
from .cli_mode import build_argparser, cli_main
from .main_menu import main_menu


def main() -> None:
    import signal

    def _sigint_handler(sig, frame):  # type: ignore
        print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW))
        sys.exit(0)

    signal.signal(signal.SIGINT, _sigint_handler)

    parser = build_argparser()
    args, _unknown = parser.parse_known_args()
    # If any action flag present, run CLI; else interactive menu
    action_flags = (
        args.dns or args.scan or args.ssl or args.ping or args.rdns
        or args.local or args.cidr or args.routes or args.latency or args.classify
    )
    try:
        if action_flags:
            rc = cli_main(args)
            sys.exit(0 if rc in (0, -1) else rc)
        main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
    except SystemExit:
        pass
    except Exception as exc:
        print(color(f"\n  [✘] Fatal error: {exc}", C.RED))
        import traceback
        traceback.print_exc()
        sys.exit(1)
