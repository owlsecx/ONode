from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════


class ONodeConfig:
    timeout:      float = 2.0
    ping_count:   int   = 4
    scan_threads: int   = 50
    trace_hops:   int   = 30
    output_dir:   str   = "onode_results"


_CFG = ONodeConfig()
