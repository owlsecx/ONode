from __future__ import annotations

from datetime import datetime
from typing import Any
import os
import threading
import time

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# UI HELPERS
# ═══════════════════════════════════════════════════════════════


def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def pause() -> None:
    try:
        input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
    except (KeyboardInterrupt, EOFError):
        pass


def print_header(title: str) -> None:
    print()
    print(color("─" * 66, C.CYAN))
    print(color(f"  ⬡  {title}", C.BOLD + C.CYAN))
    print(color("─" * 66, C.CYAN))


def section(title: str) -> None:
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))


def row(key: str, val: Any, width: int = 24, val_color: str = "") -> None:
    vc  = val_color or C.WHITE
    pad = max(width - len(str(key)), 1)
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * pad, C.CYAN) +
          color(str(val), vc))


def ok(msg: str) -> None:
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))


def err(msg: str) -> None:
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))


def warn(msg: str) -> None:
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))


def nfo(msg: str) -> None:
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(color("  [»] ", C.YELLOW) +
                    color(f"{label}{hint}: ", C.WHITE)).strip()
    except (KeyboardInterrupt, EOFError):
        print()
        return default
    return val if val else default


def _prompt_int(label: str, default: int,
                lo: int = 1, hi: int = 65535) -> int:
    raw = _prompt(label, str(default))
    try:
        v = int(raw)
        return max(lo, min(hi, v))
    except ValueError:
        return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except (KeyboardInterrupt, EOFError):
        print()
        return default
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def spinner(msg: str, stop_event: threading.Event) -> None:
    frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    i = 0
    while not stop_event.is_set():
        print(f"\r  {color(frames[i % len(frames)], C.CYAN)}  "
              f"{color(msg, C.DIM + C.WHITE)}", end="", flush=True)
        i += 1
        time.sleep(0.09)
    print("\r" + " " * (len(msg) + 12) + "\r", end="", flush=True)


def _run_spinner(msg: str, fn, *args, **kwargs):
    """Run fn(*args, **kwargs) with a spinner overlay; return result."""
    stop  = threading.Event()
    th    = threading.Thread(target=spinner, args=(msg, stop), daemon=True)
    th.start()
    try:
        result = fn(*args, **kwargs)
    finally:
        stop.set()
        th.join()
    return result
