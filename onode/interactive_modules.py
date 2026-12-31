from __future__ import annotations

import threading
import time

from .banner import banner
from .colour_design_system import C, color
from .config import _CFG
from .core_functions import _clean_host, cidr_analyze, classify_ip, dns_resolve, geoip_lookup, get_local_network, http_headers, local_routes_arp, ping_host, parse_ports, port_scan, resolve_target, reverse_dns, ssl_info, tcp_latency, traceroute, whois_lookup
from .output_save import prompt_save
from .top_ports import TOP_PORTS
from .ui_helpers import _prompt, _prompt_bool, _prompt_int, _run_spinner, clear, err, nfo, now_str, ok, print_header, row, section, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


def module_dns_resolve() -> None:
    clear(); banner()
    print_header("DNS Resolve")
    print()

    host = _prompt("Hostname or URL (e.g. github.com)")
    if not host:
        err("No hostname provided."); return

    result = _run_spinner(f"Resolving {host}…", dns_resolve, host, _CFG.timeout)

    if result.get("error") and not result.get("ips") and not result.get("aaaa"):
        err(result["error"]); return

    section("DNS Result")
    row("Hostname",  host)
    row("Canonical", result.get("canonical") or "—")
    row("Aliases",   ", ".join(result.get("aliases") or []) or "—", val_color=C.DIM)
    print()
    for ip in result.get("ips") or []:
        cls = classify_ip(ip)
        labels = ",".join(cls.get("labels") or [])
        row("A / IPv4", f"{ip}  [{labels}]", val_color=C.GREEN)
    for ip in result.get("aaaa") or []:
        row("AAAA / IPv6", ip, val_color=C.CYAN)
    recs = result.get("records") or {}
    if any(recs.values()):
        print()
        section("Extra Records (dig/host)")
        for rtype, vals in recs.items():
            if vals:
                for v in vals[:8]:
                    row(rtype, v, val_color=C.WHITE)

    result["timestamp"] = now_str()
    prompt_save(result, "DNS Resolve")



def module_local_network() -> None:
    clear(); banner()
    print_header("Local Network Info")
    print()

    result = _run_spinner("Gathering interface data…", get_local_network)

    section("System")
    row("Hostname",  result["hostname"])
    row("Local IP",  result["local_ip"],  val_color=C.GREEN)
    row("Platform",  result["platform"])
    row("Release",   result["release"])
    row("Machine",   result["machine"])
    row("Python",    result["python"])

    if result["interfaces"]:
        section("Interfaces")
        for iface in result["interfaces"]:
            row(iface.get("interface","—"), iface.get("ip","—"), val_color=C.CYAN)

    result["timestamp"] = now_str()
    prompt_save(result, "Local Network")


def module_port_scan() -> None:
    clear(); banner()
    print_header("Port Scanner")
    print()

    host = _prompt("Target hostname or IP")
    if not host:
        err("No target provided."); return

    print()
    print("  " + color("[1]", C.CYAN)    + "  Top-N common ports  (fast)")
    print("  " + color("[2]", C.YELLOW)  + "  Custom port range")
    print("  " + color("[3]", C.MAGENTA) + "  Single port")
    print("  " + color("[4]", C.RED)     + "  Full scan  1–65535  (slow)")
    print()
    mode = _prompt("Mode", "1")

    if mode == "1":
        ports = sorted(TOP_PORTS.keys())
    elif mode == "2":
        try:
            ports = parse_ports(_prompt("Ports (e.g. 1-1024 or 22,80,8000-8100)", "1-1024"))
        except ValueError as e:
            err(str(e)); return
    elif mode == "3":
        p     = _prompt_int("Port number", 80, 1, 65535)
        ports = [p]
    elif mode == "4":
        if not _prompt_bool(
            "Full scan (65535 ports) can take several minutes. Proceed?", False
        ):
            return
        ports = list(range(1, 65536))
    else:
        err("Invalid mode."); return

    # Resolve target
    try:
        ip = resolve_target(_clean_host(host))[1]
    except OSError as e:
        err(f"Cannot resolve {host}: {e}"); return

    nfo(f"Scanning {len(ports)} port(s) on {ip}")
    nfo(f"Timeout={_CFG.timeout}s  Threads={_CFG.scan_threads}")
    print()

    # Progress tracking
    _progress = {"done": 0}
    total     = len(ports)

    def _pcb(done: int, tot: int) -> None:
        _progress["done"] = done

    stop = threading.Event()

    def _progress_spinner() -> None:
        frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
        i = 0
        while not stop.is_set():
            pct = _progress["done"] * 100 // max(total, 1)
            bar_len = 20
            filled  = pct * bar_len // 100
            bar     = "█" * filled + "░" * (bar_len - filled)
            print(
                f"\r  {color(frames[i % len(frames)], C.CYAN)}  "
                f"{color(bar, C.CYAN)}  "
                f"{color(str(pct).rjust(3) + '%', C.YELLOW)}  "
                f"{color(str(_progress['done']) + '/' + str(total), C.DIM)}",
                end="", flush=True
            )
            i += 1
            time.sleep(0.12)
        print("\r" + " " * 70 + "\r", end="", flush=True)

    pth = threading.Thread(target=_progress_spinner, daemon=True)
    pth.start()
    t0         = time.time()
    try:
        open_ports = port_scan(ip, ports, _CFG.timeout, _CFG.scan_threads, _pcb)
    finally:
        stop.set()
        pth.join()
    elapsed    = time.time() - t0

    if not open_ports:
        warn(f"No open ports found  ({len(ports)} scanned in {elapsed:.1f}s)")
    else:
        section(f"Open Ports — {len(open_ports)} found in {elapsed:.1f}s")
        print(
            "  " + color("│", C.YELLOW) + "  " +
            color("PORT ".rjust(6), C.DIM) + "  " +
            color("SERVICE          ", C.DIM) +
            color("BANNER", C.DIM)
        )
        print("  " + color("│", C.YELLOW) + "  " + color("─" * 56, C.DIM))
        for p in open_ports:
            svc    = color(p["service"].ljust(16), C.YELLOW)
            portc  = color(str(p["port"]).rjust(5), C.GREEN + C.BOLD)
            bnr    = color(f"  {p['banner'][:46]}", C.DIM) if p["banner"] else ""
            print(f"  {color('│', C.YELLOW)}  {portc}  {svc}{bnr}")

    nfo(f"Scan finished in {elapsed:.2f}s  |  {len(open_ports)}/{len(ports)} open")

    data = {
        "target":        host,
        "ip":            ip,
        "ports_scanned": len(ports),
        "open_count":    len(open_ports),
        "open":          open_ports,
        "duration_s":    round(elapsed, 2),
        "timestamp":     now_str(),
    }
    prompt_save(data, "Port Scanner")


def module_ssl_info() -> None:
    clear(); banner()
    print_header("SSL/TLS Certificate Info")
    print()

    host = _prompt("Hostname (e.g. github.com)")
    if not host:
        err("No hostname provided."); return
    host = _clean_host(host)
    port = _prompt_int("Port", 443, 1, 65535)

    result = _run_spinner(
        f"Fetching SSL cert from {host}:{port}…",
        ssl_info, host, port, _CFG.timeout * 2.5
    )

    if result.get("error"):
        err(result["error"]); return

    dl  = result.get("days_left")
    dc  = C.RED if (dl is not None and dl < 30) else \
          C.ORANGE if (dl is not None and dl < 90) else C.GREEN

    section("Certificate Details")
    row("Subject CN",    result.get("subject_cn","—"))
    row("Subject Org",   result.get("subject_org","—"), val_color=C.DIM)
    row("Issuer Org",    result.get("issuer_org","—"))
    row("Issuer CN",     result.get("issuer_cn","—"),   val_color=C.DIM)
    row("Issuer Country",result.get("issuer_country","—"), val_color=C.DIM)
    row("Serial",        result.get("serial","—"),      val_color=C.DIM)
    row("Valid From",    result.get("not_before","—"),  val_color=C.DIM)
    row("Expires",       result.get("not_after","—"),
        val_color=C.RED if dl is not None and dl < 30 else C.GREEN)
    if dl is not None:
        row("Days Left",  color(str(dl) + " days", dc))
    row("TLS Version",
        result.get("tls_version","—"),
        val_color=C.GREEN if "1.3" in str(result.get("tls_version","")) else C.ORANGE)
    row("Cipher",        result.get("cipher","—"),      val_color=C.DIM)
    row("Cipher Bits",   result.get("cipher_bits","—"), val_color=C.DIM)
    row("Key",           result.get("key","—"),         val_color=C.DIM)
    row("Signature",     result.get("signature","—"),   val_color=C.DIM)
    row("Trusted",       result.get("trusted") or "not checked",
        val_color=C.GREEN if result.get("trusted") == "yes" else C.ORANGE)
    row("Covers host",   "yes" if result.get("covers_host") else "no",
        val_color=C.GREEN if result.get("covers_host") else C.RED)
    row("SAN Count",     result.get("san_count", 0))

    san = result.get("san", [])
    if san:
        section("Subject Alternative Names (first 10)")
        for s in san[:10]:
            print("  " + color("│", C.YELLOW) + "    " + color(s, C.DIM))

    if dl is not None and dl < 0:
        warn("Certificate has EXPIRED!")
    elif dl is not None and dl < 30:
        warn(f"Certificate expires in {dl} days — renew soon!")

    result["timestamp"] = now_str()
    prompt_save(result, "SSL Info")


def module_ping() -> None:
    clear(); banner()
    print_header("Ping")
    print()

    host  = _prompt("Hostname or IP")
    if not host:
        err("No target provided."); return
    count = _prompt_int("Packet count", _CFG.ping_count, 1, 20)

    nfo(f"Pinging {host} — {count} packets…")
    print()

    result = _run_spinner(f"Pinging {host}…", ping_host, host, count)

    section("Ping Result")
    row("Host",       result["host"])
    row("Reachable",  color("YES", C.GREEN) if result["reachable"] else color("NO", C.RED))
    row("Sent",       result["packets_sent"])
    row("Received",   result["packets_recv"])

    loss = (
        (result["packets_sent"] - result["packets_recv"])
        / max(result["packets_sent"], 1)
    ) * 100
    lc = C.GREEN if loss == 0 else C.ORANGE if loss < 50 else C.RED
    row("Packet Loss", color(f"{loss:.0f}%", lc))

    if result.get("ttl"):
        row("TTL", result["ttl"])
    if result.get("rtt_avg") is not None:
        row("RTT min",    f"{result.get('rtt_min','?')} ms", val_color=C.GREEN)
        row("RTT avg",    f"{result.get('rtt_avg','?')} ms", val_color=C.CYAN)
        row("RTT max",    f"{result.get('rtt_max','?')} ms", val_color=C.YELLOW)
        row("RTT jitter", f"{result.get('rtt_jitter','?')} ms", val_color=C.DIM)

    if result.get("error"):
        warn(result["error"])

    result["timestamp"] = now_str()
    prompt_save(result, "Ping")


def module_reverse_dns() -> None:
    clear(); banner()
    print_header("Reverse DNS Lookup")
    print()

    ip = _prompt("IP address")
    if not ip:
        err("No IP provided."); return

    result = _run_spinner(f"Querying PTR for {ip}…", reverse_dns, ip)

    section("Reverse DNS")
    row("IP", result["ip"])
    if result.get("hostname"):
        row("Hostname", result["hostname"], val_color=C.GREEN)
        aliases = result.get("aliases", [])
        if aliases:
            row("Aliases", ", ".join(aliases), val_color=C.DIM)
        ok("PTR record found.")
    else:
        warn(result.get("error", "No PTR record found."))

    result["timestamp"] = now_str()
    prompt_save(result, "Reverse DNS")


def module_geoip() -> None:
    clear(); banner()
    print_header("GeoIP Lookup")
    print()

    ip = _prompt("IP address or hostname (leave blank = your public IP)", "")
    if not ip:
        ip = "me"
        nfo("Looking up your public IP…")

    result = _run_spinner(f"Fetching GeoIP for {ip}…",
                          geoip_lookup, ip, _CFG.timeout * 3)

    if result.get("error"):
        err(result["error"]); return

    flag = ""
    cc   = result.get("country_code","")
    if cc:
        # Unicode flag emoji from country code
        try:
            flag = chr(ord(cc[0]) + 127397) + chr(ord(cc[1]) + 127397) + " "
        except Exception:
            flag = ""

    section("GeoIP")
    row("IP",         result.get("ip","—"),      val_color=C.GREEN)
    row("Country",    flag + result.get("country","—"))
    row("Region",     result.get("region","—"))
    row("City",       result.get("city","—"))
    row("Latitude",   result.get("latitude","—"), val_color=C.DIM)
    row("Longitude",  result.get("longitude","—"),val_color=C.DIM)
    row("Org / ISP",  result.get("org","—"),      val_color=C.DIM)
    row("ASN",        result.get("asn","—"),       val_color=C.DIM)
    row("Source",     result.get("source","—"),    val_color=C.DIM)
    row("Timezone",   result.get("timezone","—"),  val_color=C.DIM)
    row("UTC Offset", result.get("utc_offset","—"),val_color=C.DIM)

    result["timestamp"] = now_str()
    prompt_save(result, "GeoIP")


def module_whois() -> None:
    clear(); banner()
    print_header("Whois Lookup")
    print()

    domain = _prompt("Domain (e.g. github.com)")
    if not domain:
        err("No domain provided."); return

    result = _run_spinner(f"Querying WHOIS for {domain}…",
                          whois_lookup, domain, _CFG.timeout * 5)

    if result.get("error"):
        err(result["error"]); return

    section("Whois")
    row("Domain",      result.get("domain","—"))
    row("WHOIS Server",result.get("server","—"),    val_color=C.DIM)
    row("Registrar",   result.get("registrar","—"))
    row("Created",     result.get("created","—"),   val_color=C.DIM)
    row("Updated",     result.get("updated","—"),   val_color=C.DIM)
    row("Expires",     result.get("expires","—"),   val_color=C.YELLOW)
    row("Status",      result.get("status","—"),    val_color=C.DIM)

    ns = result.get("nameservers", [])
    if ns:
        row("Nameservers", len(ns))
        for n in ns[:8]:
            print("  " + color("│", C.YELLOW) + "    " + color(n, C.DIM))

    if result.get("raw") and _prompt_bool("Show raw WHOIS text?"):
        print()
        for line in result.get("raw", "").splitlines()[:80]:
            print("  " + color(line[:84], C.DIM))

    # Don't save raw in structured output
    save_result = {k: v for k, v in result.items() if k != "raw"}
    save_result["timestamp"] = now_str()
    prompt_save(save_result, "Whois")


def module_http_headers() -> None:
    clear(); banner()
    print_header("HTTP Headers")
    print()

    url = _prompt("URL or hostname (e.g. https://github.com)")
    if not url:
        err("No URL provided."); return

    result = _run_spinner(f"Fetching headers from {url}…",
                          http_headers, url, _CFG.timeout * 4)

    if result.get("error"):
        err(result["error"]); return

    sc = result.get("status_code", 0)
    sc_color = (C.GREEN if 200 <= sc < 300 else
                C.YELLOW if 300 <= sc < 400 else C.RED)

    section("Response")
    row("URL",         result.get("url","—"))
    row("Final URL",   result.get("final_url", result.get("url","—")), val_color=C.DIM)
    row("Status Code", color(str(sc), sc_color))
    row("Status Msg",  result.get("status_msg","—"), val_color=sc_color)

    redirects = result.get("redirects", [])
    if redirects:
        section("Redirects")
        for r in redirects:
            print("  " + color("│", C.YELLOW) + f"  {color(str(r['code']), C.YELLOW)}  "
                  + color(r["from"][:40], C.DIM) + color(" → ", C.CYAN)
                  + color(r["to"][:40], C.WHITE))

    section("Headers")
    HIGHLIGHT = {
        "server", "x-powered-by", "content-type", "content-security-policy",
        "strict-transport-security", "x-frame-options", "x-content-type-options",
        "set-cookie", "location", "cache-control", "last-modified", "etag",
        "access-control-allow-origin",
    }
    headers = result.get("headers", {})
    for k, v in sorted(headers.items()):
        vc = C.YELLOW if k.lower() in HIGHLIGHT else C.DIM
        row(k, str(v)[:70], val_color=vc)

    result["timestamp"] = now_str()
    prompt_save(result, "HTTP Headers")


def module_traceroute() -> None:
    clear(); banner()
    print_header("Traceroute")
    print()

    host = _prompt("Destination hostname or IP")
    if not host:
        err("No destination provided."); return

    max_hops = _prompt_int("Max hops", _CFG.trace_hops, 5, 64)

    nfo(f"Tracing route to {host} (max {max_hops} hops)…")
    print()

    result = _run_spinner(f"Tracing {host}…",
                          traceroute, host, max_hops)

    if result.get("error"):
        err(result["error"]); return

    hops = result.get("hops", [])
    if not hops:
        warn("No hops recorded. (May require root/sudo for raw ICMP)")
        if result.get("raw"):
            print()
            for line in result["raw"].splitlines()[:30]:
                print("  " + color(line[:80], C.DIM))
    else:
        section(f"Route to {host}")
        print("  " + color("│", C.YELLOW) + "  " +
              color("HOP  IP               RTT        HOSTNAME", C.DIM + C.BOLD))
        print("  " + color("│", C.YELLOW) + "  " + color("─" * 56, C.DIM))
        for hop in hops:
            hop_c  = color(str(hop["hop"]).rjust(3), C.CYAN)
            ip_c   = color(str(hop["ip"]).ljust(16), C.GREEN)
            rtt_c  = color(str(hop["rtt"]).ljust(10), C.YELLOW)
            ptr_c  = color(hop["ptr"][:30], C.DIM)
            print(f"  {color('│', C.YELLOW)}  {hop_c}  {ip_c}  {rtt_c}  {ptr_c}")

    # Remove raw before save
    save_result = {k: v for k, v in result.items() if k != "raw"}
    save_result["host"]      = host
    save_result["max_hops"]  = max_hops
    save_result["timestamp"] = now_str()
    prompt_save(save_result, "Traceroute")



def module_cidr() -> None:
    clear(); banner()
    print_header("CIDR / Subnet Calculator")
    print()
    nfo("Fully offline — no network access required.")
    print()
    cidr = _prompt("CIDR (e.g. 192.168.1.0/24 or 10.0.0.5/28)")
    if not cidr:
        err("No CIDR provided."); return
    result = cidr_analyze(cidr)
    if result.get("error"):
        err(result["error"]); return
    section("Subnet")
    for key in ("network", "broadcast", "netmask", "hostmask", "prefixlen",
                "num_addresses", "num_hosts", "first_host", "last_host",
                "is_private", "version"):
        row(key.replace("_", " ").title(), result.get(key))
    # Also classify network address
    cls = classify_ip(result["network"])
    row("Labels", ", ".join(cls.get("labels") or []))
    result["timestamp"] = now_str()
    prompt_save(result, "CIDR")


def module_routes_arp() -> None:
    clear(); banner()
    print_header("Local Routes & Neighbors")
    print()
    nfo("Reads local kernel tables only (ip route / ip neigh /proc).")
    print()
    result = _run_spinner("Reading local tables…", local_routes_arp)
    if result.get("error"):
        err(result["error"])
    section("IPv4 Routes")
    routes = result.get("routes") or []
    if not routes:
        warn("No routes found.")
    for r in routes:
        print("  " + color("→ ", C.CYAN) + color(r, C.WHITE))
    print()
    section("Neighbors / ARP")
    neigh = result.get("neighbors") or []
    if not neigh:
        warn("No neighbors found.")
    for n in neigh:
        print("  " + color("• ", C.YELLOW) + color(n, C.WHITE))
    result["timestamp"] = now_str()
    prompt_save(result, "RoutesARP")


def module_tcp_latency() -> None:
    clear(); banner()
    print_header("TCP Connect Latency")
    print()
    nfo("Safe for localhost / authorised targets only.")
    print()
    host = _prompt("Host", "127.0.0.1")
    if not host:
        err("No host."); return
    port = _prompt_int("Port", 80, 1, 65535)
    samples = _prompt_int("Samples", 5, 1, 50)
    result = _run_spinner(
        f"Probing {host}:{port} ×{samples}…",
        tcp_latency, host, port, samples, _CFG.timeout,
    )
    if result.get("error"):
        err(result["error"]); return
    section("Latency")
    row("Host", result.get("host"))
    row("IP", result.get("ip", "—"))
    row("Port", result.get("port"))
    row("Success", f"{result.get('success')}/{samples}")
    row("Avg ms", result.get("avg_ms") if result.get("avg_ms") is not None else "—", val_color=C.GREEN)
    row("Min ms", result.get("min_ms") if result.get("min_ms") is not None else "—")
    row("Max ms", result.get("max_ms") if result.get("max_ms") is not None else "—")
    result["timestamp"] = now_str()
    prompt_save(result, "TCPLatency")


def module_ip_classify() -> None:
    clear(); banner()
    print_header("IP Classification (Offline)")
    print()
    ip = _prompt("IP address", "127.0.0.1")
    if not ip:
        err("No IP."); return
    result = classify_ip(ip)
    if result.get("error"):
        err(result["error"]); return
    section("Classification")
    row("IP", result["ip"])
    row("Version", result["version"])
    row("Labels", ", ".join(result["labels"]), val_color=C.GREEN)
    result["timestamp"] = now_str()
    prompt_save(result, "IPClassify")


def module_settings() -> None:
    clear(); banner()
    print_header("Settings")
    print()
    cfg = _CFG

    section("Current Settings")
    row("Timeout",       f"{cfg.timeout}s")
    row("Ping count",    cfg.ping_count)
    row("Scan threads",  cfg.scan_threads)
    row("Trace hops",    cfg.trace_hops)
    row("Output dir",    cfg.output_dir)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    try:
        t = float(_prompt("Timeout (s)", str(cfg.timeout)))
        cfg.timeout = max(0.5, min(30.0, t))
    except ValueError:
        pass
    cfg.ping_count   = _prompt_int("Ping count",    cfg.ping_count,  1,  20)
    cfg.scan_threads = _prompt_int("Scan threads",  cfg.scan_threads, 1, 500)
    cfg.trace_hops   = _prompt_int("Traceroute max hops", cfg.trace_hops, 5, 64)
    cfg.output_dir   = _prompt("Output directory",  cfg.output_dir)

    print()
    ok("Settings updated.")
