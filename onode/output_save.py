from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import csv
import json

from .colour_design_system import C, color
from .config import _CFG
from .ui_helpers import _prompt, err, nfo, now_str, ok, ts_compact

# ═══════════════════════════════════════════════════════════════
# OUTPUT / SAVE ENGINE
# ═══════════════════════════════════════════════════════════════


def _flatten(data: Dict, prefix: str = "") -> List[Tuple[str, Any]]:
    """Flatten a nested dict into (key, value) pairs for CSV."""
    items: List[Tuple[str, Any]] = []
    for k, v in data.items():
        full_key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            items.extend(_flatten(v, full_key))
        elif isinstance(v, list):
            items.append((full_key, "; ".join(str(i) for i in v)))
        else:
            items.append((full_key, v))
    return items


def _save_json(data: Dict, path: Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def _save_txt(data: Dict, path: Path, title: str = "ONode Report") -> None:
    lines = [
        "=" * 66,
        f"  {title}",
        f"  Generated : {now_str()}",
        f"  ONode v1.0 — owlsec.org",
        "=" * 66,
        "",
    ]
    def _dump(d: Any, indent: int = 0) -> None:
        prefix = "  " * indent
        if isinstance(d, dict):
            for k, v in d.items():
                if isinstance(v, (dict, list)):
                    lines.append(f"{prefix}{k}:")
                    _dump(v, indent + 1)
                else:
                    lines.append(f"{prefix}{k:<28}{v}")
        elif isinstance(d, list):
            for item in d:
                if isinstance(item, dict):
                    _dump(item, indent)
                    lines.append("")
                else:
                    lines.append(f"{prefix}- {item}")
    _dump(data)
    lines.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def _save_csv(data: Dict, path: Path) -> None:
    import csv
    pairs = _flatten(data)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["field", "value"])
        writer.writerows(pairs)


def prompt_save(data: Dict, module_name: str) -> None:
    """Ask user how to save, then save accordingly."""
    print()
    print(color("  ┌─ Save Results", C.YELLOW + C.BOLD))
    print("  " + color("│", C.YELLOW) + "  " + color("[1]", C.GREEN)   + "  JSON         — full structured report")
    print("  " + color("│", C.YELLOW) + "  " + color("[2]", C.CYAN)    + "  Plain text    — human-readable summary")
    print("  " + color("│", C.YELLOW) + "  " + color("[3]", C.YELLOW)  + "  CSV           — tabular flat format")
    print("  " + color("│", C.YELLOW) + "  " + color("[4]", C.MAGENTA) + "  All formats   — JSON + TXT + CSV")
    print("  " + color("│", C.YELLOW) + "  " + color("[0]", C.DIM)     + "  Skip / Don't save")
    print()

    choice = _prompt("Save format", "0")
    if choice == "0" or not choice:
        nfo("Result not saved.")
        return

    out_dir = Path(_CFG.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    ts      = ts_compact()
    slug    = module_name.lower().replace(" ", "_")
    base    = out_dir / f"onode_{slug}_{ts}"

    data["_meta"] = {
        "tool":      "ONode",
        "version":   "v1.0",
        "module":    module_name,
        "timestamp": now_str(),
        "website":   "owlsec.org",
    }

    saved: List[str] = []
    try:
        if choice in ("1", "4"):
            p = base.with_suffix(".json")
            _save_json(data, p)
            saved.append(str(p))
        if choice in ("2", "4"):
            p = base.with_suffix(".txt")
            _save_txt(data, p, title=f"ONode — {module_name}")
            saved.append(str(p))
        if choice in ("3", "4"):
            p = base.with_suffix(".csv")
            _save_csv(data, p)
            saved.append(str(p))
    except PermissionError as e:
        err(f"Permission denied: {e}")
        return
    except Exception as e:
        err(f"Save failed: {e}")
        return

    for path in saved:
        ok(f"Saved → {path}")
