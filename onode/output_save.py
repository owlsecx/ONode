from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import csv
import io
import json

from .colour_design_system import C, color
from .config import _CFG
from .htmlkit import html_page, html_table, html_tiles
from .identity import DEV, SITE, TOOL, VERSION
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
        elif isinstance(v, list) and any(isinstance(i, dict) for i in v):
            for n, item in enumerate(v, 1):
                items.extend(_flatten(item, f"{full_key}.{n}") if isinstance(item, dict) else [(f"{full_key}.{n}", item)])
        elif isinstance(v, list):
            items.append((full_key, "; ".join(str(i) for i in v)))
        else:
            items.append((full_key, v))
    return items


def to_json(sections: Dict[str, Dict]) -> str:
    """One result as it is; several under their names."""
    data = next(iter(sections.values())) if len(sections) == 1 else sections
    return json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n"


def to_txt(sections: Dict[str, Dict]) -> str:
    lines = ["=" * 66, f"  {TOOL} — {', '.join(sections)}", f"  Generated : {now_str()}",
             f"  {TOOL} v{VERSION} — {SITE}", "=" * 66, ""]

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
    for title, data in sections.items():
        if len(sections) > 1:
            lines += [title, "-" * 66]
        _dump(data)
        lines.append("")
    return "\n".join(lines)


def to_csv(sections: Dict[str, Dict]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["field", "value"])
    for title, data in sections.items():
        for key, value in _flatten(data, title if len(sections) > 1 else ""):
            text = str(value)
            # a spreadsheet must not run a text as a formula
            writer.writerow([key, "'" + text if text[:1] in ("=", "+", "@") else value])
    return buf.getvalue()


def to_html(sections: Dict[str, Dict]) -> str:
    failed = [t for t, d in sections.items() if d.get("error")]
    body = html_tiles([("Checks", len(sections), ""), ("Failed", len(failed), ", ".join(failed))])
    for title, data in sections.items():
        body += f"<h2>{title}</h2>"
        plain, tables = [], []
        for key, value in data.items():
            name = key.replace("_", " ")
            if key.startswith("_") or value in (None, "", [], {}):
                continue
            if isinstance(value, list) and isinstance(value[0], dict):
                heads = list(dict.fromkeys(k for item in value for k in item))
                tables.append((name, heads, [[item.get(h, "") for h in heads] for item in value]))
            elif isinstance(value, dict):
                rows = [[k, "\n".join(map(str, v)) if isinstance(v, list) else v] for k, v in value.items() if v]
                tables.append((name, ["Name", "Value"], rows))
            elif key == "raw":
                continue
            else:
                plain.append([name, ", ".join(map(str, value)) if isinstance(value, list) else value])
        body += html_table(["Item", "Value"], plain)
        for name, heads, rows in tables:
            if rows:
                body += f"<h2>{title}: {name}</h2>" + html_table(heads, rows)
    return html_page(TOOL, VERSION, f"{DEV} · {SITE}", "network diagnostics", [("Generated", now_str())], body)


FORMATS = {"json": to_json, "txt": to_txt, "csv": to_csv, "html": to_html}


def save_file(path: Path, sections: Dict[str, Dict]) -> bool:
    """Write one report; its ending decides the format."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(FORMATS[path.suffix.lower()[1:]](sections), encoding="utf-8")
        ok(f"Saved → {path}")
        return True
    except OSError as e:
        err(f"Save failed: {e}")
        return False


def prompt_save(data: Dict, module_name: str) -> None:
    """Ask user how to save, then save accordingly."""
    print()
    print(color("  ┌─ Save Results", C.YELLOW + C.BOLD))
    print("  " + color("│", C.YELLOW) + "  " + color("[1]", C.GREEN)   + "  JSON          — full structured report")
    print("  " + color("│", C.YELLOW) + "  " + color("[2]", C.CYAN)    + "  Plain text    — human-readable summary")
    print("  " + color("│", C.YELLOW) + "  " + color("[3]", C.YELLOW)  + "  CSV           — tabular flat format")
    print("  " + color("│", C.YELLOW) + "  " + color("[4]", C.MAGENTA) + "  All formats   — JSON + TXT + CSV + HTML")
    print("  " + color("│", C.YELLOW) + "  " + color("[5]", C.BLUE)    + "  HTML          — one self-contained page")
    print("  " + color("│", C.YELLOW) + "  " + color("[0]", C.DIM)     + "  Skip / Don't save")
    print()

    choice = _prompt("Save format", "0")
    kinds = {"1": ["json"], "2": ["txt"], "3": ["csv"], "4": ["json", "txt", "csv", "html"], "5": ["html"]}.get(choice)
    if not kinds:
        nfo("Result not saved.")
        return
    base = Path(_CFG.output_dir).expanduser() / f"onode_{module_name.lower().replace(' ', '_')}_{ts_compact()}"
    data["_meta"] = {
        "tool":      TOOL,
        "version":   "v" + VERSION,
        "module":    module_name,
        "timestamp": now_str(),
        "website":   SITE,
    }
    for kind in kinds:
        save_file(base.with_name(base.name + "." + kind), {module_name: data})
