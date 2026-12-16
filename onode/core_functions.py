from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import json
import platform
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request

from .top_ports import TOP_PORTS

# ═══════════════════════════════════════════════════════════════
# CORE FUNCTIONS
# ═══════════════════════════════════════════════════════════════


def _clean_host(raw: str) -> str:
    """Strip scheme and path from a raw hostname/URL."""
    h = raw.strip()
    h = re.sub(r'^https?://', '', h)
    h = h.split("/")[0].split("?")[0].split("#")[0]
    return h.rstrip(".")


# ── DNS ──────────────────────────────────────────────────────────────────

def dns_resolve(hostname: str, timeout: float = 2.0) -> Dict:
    result: Dict[str, Any] = {
        "hostname": hostname,
        "canonical": "",
        "aliases": [],
        "ips": [],
        "aaaa": [],
        "records": {},
        "error": None,
    }
    try:
        socket.setdefaulttimeout(timeout)
        info = socket.gethostbyname_ex(hostname)
        result["canonical"] = info[0]
        result["aliases"]   = list(info[1])
        result["ips"]       = list(info[2])
    except socket.gaierror as e:
        result["error"] = str(e)
    except Exception as e:
        result["error"] = str(e)
    finally:
        socket.setdefaulttimeout(None)
    # Dual-stack via getaddrinfo
    try:
        seen_v4, seen_v6 = set(result["ips"]), set()
        for fam, *_rest, sa in socket.getaddrinfo(hostname, None):
            addr = sa[0]
            if fam == socket.AF_INET6 and addr not in seen_v6:
                seen_v6.add(addr)
                result["aaaa"].append(addr)
            elif fam == socket.AF_INET and addr not in seen_v4:
                seen_v4.add(addr)
                result["ips"].append(addr)
    except Exception:
        pass
    # Optional dig/host for MX/NS/TXT/SOA (offline-friendly when local resolver answers)
    result["ips"] = list(dict.fromkeys(result["ips"]))
    result["aaaa"] = list(dict.fromkeys(result["aaaa"]))
    result["records"] = _dns_extra_records(hostname, timeout)
    return result


def _dns_extra_records(hostname: str, timeout: float = 2.0) -> Dict[str, List[str]]:
    """Best-effort MX/NS/TXT/SOA via dig or host; empty if unavailable."""
    out: Dict[str, List[str]] = {"MX": [], "NS": [], "TXT": [], "SOA": [], "CNAME": []}
    dig = _which("dig")
    if dig:
        for rtype in ("MX", "NS", "TXT", "SOA", "CNAME"):
            try:
                proc = subprocess.run(
                    [dig, "+short", "+time=2", "+tries=1", hostname, rtype],
                    capture_output=True, text=True, timeout=timeout + 1,
                )
                lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                out[rtype] = lines
            except Exception:
                pass
        return out
    host_bin = _which("host")
    if host_bin:
        try:
            proc = subprocess.run(
                [host_bin, "-a", hostname],
                capture_output=True, text=True, timeout=timeout + 2,
            )
            for ln in proc.stdout.splitlines():
                u = ln.upper()
                for rtype in ("MX", "NS", "TXT", "SOA", "CNAME"):
                    if f" {rtype} " in u or f"\t{rtype}\t" in u:
                        out[rtype].append(ln.strip())
        except Exception:
            pass
    return out


def _which(name: str) -> Optional[str]:
    from shutil import which
    return which(name)


def classify_ip(ip: str) -> Dict[str, Any]:
    """Offline IP classification — RFC1918, CGNAT, special-use, etc."""
    info: Dict[str, Any] = {"ip": ip, "version": None, "labels": [], "error": None}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError as e:
        info["error"] = str(e)
        return info
    info["version"] = addr.version
    labels = []
    if addr.is_loopback: labels.append("loopback")
    if addr.is_private: labels.append("private")
    if addr.is_link_local: labels.append("link-local")
    if addr.is_multicast: labels.append("multicast")
    if addr.is_reserved: labels.append("reserved")
    if addr.is_unspecified: labels.append("unspecified")
    if addr.is_global: labels.append("global")
    if addr.version == 4:
        n = int(addr)
        if ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address("100.127.255.255"):
            labels.append("cgnat-rfc6598")
        if ipaddress.IPv4Address("192.0.2.0") <= addr <= ipaddress.IPv4Address("192.0.2.255"):
            labels.append("documentation-TEST-NET-1")
        if ipaddress.IPv4Address("198.51.100.0") <= addr <= ipaddress.IPv4Address("198.51.100.255"):
            labels.append("documentation-TEST-NET-2")
        if ipaddress.IPv4Address("203.0.113.0") <= addr <= ipaddress.IPv4Address("203.0.113.255"):
            labels.append("documentation-TEST-NET-3")
        if ipaddress.IPv4Address("169.254.0.0") <= addr <= ipaddress.IPv4Address("169.254.255.255"):
            labels.append("apipa")
    info["labels"] = sorted(set(labels)) or ["public-unclassified"]
    return info


def cidr_analyze(cidr: str) -> Dict[str, Any]:
    """Offline CIDR / subnet calculator."""
    result: Dict[str, Any] = {"input": cidr, "error": None}
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        result["error"] = str(e)
        return result
    result.update({
        "network": str(net.network_address),
        "broadcast": str(getattr(net, "broadcast_address", "")),
        "netmask": str(net.netmask),
        "hostmask": str(net.hostmask),
        "prefixlen": net.prefixlen,
        "num_addresses": net.num_addresses,
        "num_hosts": max(net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0), 0),
        "is_private": net.is_private,
        "version": net.version,
        "first_host": str(list(net.hosts())[0]) if net.num_addresses > 2 else str(net.network_address),
        "last_host": str(list(net.hosts())[-1]) if net.num_addresses > 2 else str(getattr(net, "broadcast_address", net.network_address)),
    })
    return result


def local_routes_arp() -> Dict[str, Any]:
    """Read local routing table and ARP/neigh cache (Linux /proc + ip)."""
    out: Dict[str, Any] = {"routes": [], "neighbors": [], "error": None}
    # routes via `ip route` or /proc/net/route
    try:
        if _which("ip"):
            proc = subprocess.run(["ip", "-4", "route", "show"], capture_output=True, text=True, timeout=5)
            out["routes"] = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][:80]
            proc2 = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=5)
            out["neighbors"] = [ln.strip() for ln in proc2.stdout.splitlines() if ln.strip()][:80]
        else:
            # /proc fallback
            path = Path("/proc/net/route")
            if path.exists():
                lines = path.read_text().splitlines()[1:]
                for ln in lines[:40]:
                    parts = ln.split()
                    if len(parts) >= 8:
                        dest = socket.inet_ntoa(bytes.fromhex(parts[1])[::-1])
                        gw   = socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
                        mask = socket.inet_ntoa(bytes.fromhex(parts[7])[::-1])
                        out["routes"].append(f"{dest} via {gw} mask {mask} dev {parts[0]}")
            arp = Path("/proc/net/arp")
            if arp.exists():
                for ln in arp.read_text().splitlines()[1:40]:
                    out["neighbors"].append(ln.strip())
    except Exception as e:
        out["error"] = str(e)
    return out


def tcp_latency(host: str, port: int = 80, samples: int = 5, timeout: float = 2.0) -> Dict[str, Any]:
    """TCP connect latency probe (offline-friendly against localhost)."""
    result: Dict[str, Any] = {
        "host": host, "port": port, "samples": [], "avg_ms": None,
        "min_ms": None, "max_ms": None, "success": 0, "error": None,
    }
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        result["error"] = f"resolve: {e}"
        return result
    result["ip"] = ip
    times = []
    for _ in range(max(1, samples)):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            s.connect((ip, port))
            ms = (time.perf_counter() - t0) * 1000.0
            times.append(ms)
            result["success"] += 1
        except Exception as e:
            result["samples"].append({"ok": False, "error": str(e)})
        finally:
            try: s.close()
            except Exception: pass
    if times:
        result["samples"] = [{"ok": True, "ms": round(t, 2)} for t in times]
        result["avg_ms"] = round(sum(times) / len(times), 2)
        result["min_ms"] = round(min(times), 2)
        result["max_ms"] = round(max(times), 2)
    return result


# ── LOCAL NETWORK ─────────────────────────────────────────────────────────

def get_local_network() -> Dict:
    result: Dict = {
        "hostname":   socket.gethostname(),
        "local_ip":   "127.0.0.1",
        "platform":   platform.system(),
        "release":    platform.release(),
        "machine":    platform.machine(),
        "python":     platform.python_version(),
        "interfaces": [],
    }
    # Best-effort outbound IP
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
            result["local_ip"] = s.getsockname()[0]
        except Exception:
            pass

    # Enumerate interfaces
    try:
        if platform.system() == "Windows":
            out = subprocess.check_output("ipconfig", text=True, timeout=5)
            pattern = r'IPv4.*?:\s*(\d+\.\d+\.\d+\.\d+)'
        else:
            out = subprocess.check_output(
                ["ip", "-o", "addr", "show"],
                text=True, timeout=5, stderr=subprocess.DEVNULL
            )
            pattern = r'inet\s+(\d+\.\d+\.\d+\.\d+)'

        iface_line_re = re.compile(r'^\s*\d+:\s+(\S+)', re.MULTILINE)
        inet_re       = re.compile(pattern)

        if platform.system() != "Windows":
            for line in out.splitlines():
                m_if  = re.match(r'^\s*\d+:\s+(\S+)', line)
                m_ip  = inet_re.search(line)
                if m_if and m_ip:
                    iface = m_if.group(1).rstrip(":")
                    ip    = m_ip.group(1)
                    entry = {"interface": iface, "ip": ip}
                    if entry not in result["interfaces"]:
                        result["interfaces"].append(entry)
        else:
            for ip in inet_re.findall(out):
                if ip not in [x.get("ip") for x in result["interfaces"]]:
                    result["interfaces"].append({"interface": "—", "ip": ip})
    except Exception:
        pass
    return result


# ── PORT SCAN ─────────────────────────────────────────────────────────────

def scan_port(host: str, port: int, timeout: float) -> Tuple[int, bool, str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) != 0:
                return port, False, ""
        # Port open — attempt banner grab on a fresh socket
        banner_str = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as b:
                b.settimeout(1.2)
                b.connect((host, port))
                b.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                raw = b.recv(256)
                banner_str = raw.decode("utf-8", errors="replace") \
                               .strip().replace("\r", "").split("\n")[0][:70]
        except Exception:
            pass
        return port, True, banner_str
    except Exception:
        return port, False, ""


def port_scan(
    host: str,
    ports: List[int],
    timeout: float = 2.0,
    max_workers: int = 50,
    progress_cb=None,
) -> List[Dict]:
    results = []
    done    = 0
    total   = len(ports)
    lock    = threading.Lock()

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            port, is_open, banner_str = future.result()
            with lock:
                done += 1
                if progress_cb:
                    progress_cb(done, total)
            if is_open:
                results.append({
                    "port":    port,
                    "state":   "open",
                    "service": TOP_PORTS.get(port, "unknown"),
                    "banner":  banner_str,
                })
    return sorted(results, key=lambda x: x["port"])


# ── SSL / TLS ─────────────────────────────────────────────────────────────

def ssl_info(host: str, port: int = 443, timeout: float = 5.0) -> Dict:
    result: Dict = {"host": host, "port": port, "error": None}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert   = ssock.getpeercert()
                cipher = ssock.cipher()
                ver    = ssock.version()

        subject  = dict(x[0] for x in cert.get("subject", []))
        issuer   = dict(x[0] for x in cert.get("issuer", []))
        san_list = [f"{t}:{v}" for t, v in cert.get("subjectAltName", [])]

        not_after  = cert.get("notAfter", "")
        not_before = cert.get("notBefore", "")
        expires_dt = None
        days_left  = None
        if not_after:
            try:
                expires_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left  = (expires_dt - datetime.utcnow()).days
            except Exception:
                pass

        result.update({
            "subject_cn":  subject.get("commonName", ""),
            "subject_org": subject.get("organizationName", ""),
            "issuer_org":  issuer.get("organizationName", ""),
            "issuer_cn":   issuer.get("commonName", ""),
            "issuer_country": issuer.get("countryName", ""),
            "not_before":  not_before,
            "not_after":   not_after,
            "days_left":   days_left,
            "san":         san_list[:20],
            "san_count":   len(san_list),
            "tls_version": ver,
            "cipher":      cipher[0] if cipher else "",
            "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else "",
            "serial":      str(cert.get("serialNumber", "")),
        })
    except ssl.SSLError as e:
        result["error"] = f"SSL error: {e}"
    except ConnectionRefusedError:
        result["error"] = f"Port {port} refused"
    except socket.timeout:
        result["error"] = f"Connection timed out after {timeout}s"
    except Exception as e:
        result["error"] = str(e)
    return result


# ── PING ─────────────────────────────────────────────────────────────────

def ping_host(host: str, count: int = 4) -> Dict:
    result: Dict = {
        "host":         host,
        "reachable":    False,
        "packets_sent": count,
        "packets_recv": 0,
        "rtts":         [],
        "error":        None,
    }
    system = platform.system()
    try:
        if system == "Windows":
            cmd = ["ping", "-n", str(count), host]
        else:
            cmd = ["ping", "-c", str(count), "-W", "2", host]

        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=count * 4 + 5
        )
        out = proc.stdout + proc.stderr

        rtt_matches = re.findall(r'time[=<](\d+\.?\d*)\s*ms', out, re.IGNORECASE)
        result["rtts"]         = [float(r) for r in rtt_matches]
        result["packets_recv"] = len(result["rtts"])
        result["reachable"]    = result["packets_recv"] > 0

        if result["rtts"]:
            rtts = result["rtts"]
            result["rtt_min"]   = round(min(rtts), 2)
            result["rtt_max"]   = round(max(rtts), 2)
            result["rtt_avg"]   = round(sum(rtts) / len(rtts), 2)
            result["rtt_jitter"]= round(max(rtts) - min(rtts), 2)

        # Try to grab TTL
        ttl_m = re.search(r'ttl[=<](\d+)', out, re.IGNORECASE)
        if ttl_m:
            result["ttl"] = int(ttl_m.group(1))

        if proc.returncode != 0 and not result["reachable"]:
            result["error"] = "Host unreachable or ICMP blocked"
    except FileNotFoundError:
        result["error"] = "ping command not found on PATH"
    except subprocess.TimeoutExpired:
        result["error"] = "ping timed out"
    except Exception as e:
        result["error"] = str(e)
    return result


# ── REVERSE DNS ───────────────────────────────────────────────────────────

def reverse_dns(ip: str) -> Dict:
    result: Dict = {"ip": ip, "hostname": None, "error": None}
    try:
        ipaddress.ip_address(ip)   # validate first
        data = socket.gethostbyaddr(ip)
        result["hostname"] = data[0]
        result["aliases"]  = list(data[1])
    except ValueError:
        result["error"] = "Invalid IP address format"
    except socket.herror as e:
        result["error"] = f"No PTR record found: {e}"
    except Exception as e:
        result["error"] = str(e)
    return result


# ── GEOIP ─────────────────────────────────────────────────────────────────

def geoip_lookup(ip: str, timeout: float = 6.0) -> Dict:
    import urllib.request
    import urllib.error
    url = f"https://ipapi.co/{ip}/json/"
    req = urllib.request.Request(
        url, headers={"User-Agent": "ONode/1.0 owlsec.org"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        if data.get("error"):
            return {"ip": ip, "error": data.get("reason", "API error")}
        return {
            "ip":        data.get("ip", ip),
            "city":      data.get("city", ""),
            "region":    data.get("region", ""),
            "country":   data.get("country_name", ""),
            "country_code": data.get("country_code", ""),
            "latitude":  data.get("latitude", ""),
            "longitude": data.get("longitude", ""),
            "org":       data.get("org", ""),
            "asn":       data.get("asn", ""),
            "timezone":  data.get("timezone", ""),
            "utc_offset":data.get("utc_offset", ""),
            "error":     None,
        }
    except urllib.error.HTTPError as e:
        return {"ip": ip, "error": f"HTTP {e.code}: {e.reason}"}
    except Exception as e:
        return {"ip": ip, "error": str(e)}


# ── WHOIS ─────────────────────────────────────────────────────────────────

_WHOIS_SERVERS: Dict[str, str] = {
    "com":   "whois.verisign-grs.com",
    "net":   "whois.verisign-grs.com",
    "org":   "whois.pir.org",
    "io":    "whois.nic.io",
    "co":    "whois.nic.co",
    "uk":    "whois.nic.uk",
    "de":    "whois.denic.de",
    "ru":    "whois.tcinet.ru",
    "fr":    "whois.afnic.fr",
    "nl":    "whois.domain-registry.nl",
    "au":    "whois.auda.org.au",
    "ca":    "whois.cira.ca",
    "jp":    "whois.jprs.jp",
    "cn":    "whois.cnnic.cn",
    "in":    "whois.inregistry.net",
    "br":    "whois.registro.br",
    "eu":    "whois.eu",
    "info":  "whois.afilias.net",
    "biz":   "whois.biz",
    "app":   "whois.nic.google",
    "dev":   "whois.nic.google",
}


def whois_lookup(domain: str, timeout: float = 10.0) -> Dict:
    domain = _clean_host(domain).lower()
    result: Dict = {"domain": domain, "raw": "", "error": None}

    tld    = domain.rsplit(".", 1)[-1] if "." in domain else ""
    server = _WHOIS_SERVERS.get(tld, "whois.iana.org")
    result["server"] = server

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((server, 43))
            s.sendall((domain + "\r\n").encode())
            chunks: List[bytes] = []
            while True:
                chunk = s.recv(8192)
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        result["raw"] = raw

        # Parse key fields
        _field_map = {
            "registrar":  ["registrar:"],
            "created":    ["creation date:", "created:", "registered:"],
            "updated":    ["updated date:", "last updated:", "last-changed:"],
            "expires":    ["registry expiry date:", "expir", "expiration date:"],
            "status":     ["domain status:"],
        }
        for field, patterns in _field_map.items():
            for line in raw.splitlines():
                low = line.lower().strip()
                for pat in patterns:
                    if low.startswith(pat):
                        val = line.split(":", 1)[1].strip()[:60]
                        if field not in result and val:
                            result[field] = val
                        break

        # Nameservers
        ns_set: List[str] = []
        for line in raw.splitlines():
            low = line.lower().strip()
            if low.startswith("name server:") or low.startswith("nserver:"):
                ns = line.split(":", 1)[1].strip().lower()
                if ns and ns not in ns_set:
                    ns_set.append(ns)
        if ns_set:
            result["nameservers"] = ns_set

    except socket.timeout:
        result["error"] = f"WHOIS server timed out ({server})"
    except Exception as e:
        result["error"] = str(e)
    return result


# ── HTTP HEADERS ──────────────────────────────────────────────────────────

def http_headers(url: str, timeout: float = 8.0) -> Dict:
    import urllib.request
    import urllib.error
    result: Dict = {"url": url, "error": None, "headers": {}, "redirects": []}

    # Ensure scheme
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(NoRedirect)
    current_url = url

    try:
        for _ in range(10):  # max redirect follows
            req = urllib.request.Request(
                current_url,
                headers={"User-Agent": "ONode/1.0 owlsec.org"}
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    result["status_code"] = resp.status
                    result["status_msg"]  = resp.reason
                    result["final_url"]   = resp.url
                    result["headers"]     = dict(resp.headers)
                    break
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308):
                    loc = e.headers.get("Location", "")
                    if loc:
                        result["redirects"].append(
                            {"from": current_url, "to": loc, "code": e.code}
                        )
                        current_url = loc
                        continue
                result["status_code"] = e.code
                result["status_msg"]  = e.reason
                result["headers"]     = dict(e.headers)
                break
    except urllib.error.URLError as e:
        result["error"] = f"URL error: {e.reason}"
    except Exception as e:
        result["error"] = str(e)
    return result


# ── TRACEROUTE ────────────────────────────────────────────────────────────

def traceroute(host: str, max_hops: int = 30) -> Dict:
    result: Dict = {"host": host, "hops": [], "error": None}
    system = platform.system()
    try:
        if system == "Windows":
            cmd = ["tracert", "-d", "-h", str(max_hops), host]
        else:
            # prefer traceroute, fallback to tracepath
            tr_bin = "traceroute"
            try:
                subprocess.run(["which", "traceroute"],
                               capture_output=True, check=True)
            except Exception:
                tr_bin = "tracepath"
            if tr_bin == "traceroute":
                cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "2", host]
            else:
                cmd = ["tracepath", "-n", "-m", str(max_hops), host]

        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=max_hops * 6
        )
        out  = proc.stdout + proc.stderr
        result["raw"] = out

        hop_re = re.compile(
            r'^\s*(\d+)\s+([\d.*]+)\s+(?:ms\s+)?([\d.*]+)\s+ms', re.MULTILINE
        )
        for m in hop_re.finditer(out):
            hop_num = int(m.group(1))
            ip_or   = m.group(2)
            rtt     = m.group(3)
            host_r  = "* * *"
            if ip_or not in ("*", ""):
                try:
                    host_r = socket.gethostbyaddr(ip_or)[0]
                except Exception:
                    host_r = ip_or
            result["hops"].append({
                "hop": hop_num,
                "ip":  ip_or if ip_or != "*" else "*",
                "rtt": rtt + " ms" if rtt != "*" else "*",
                "ptr": host_r,
            })
    except FileNotFoundError:
        result["error"] = "traceroute / tracepath not found. Install traceroute."
    except subprocess.TimeoutExpired:
        result["error"] = "Traceroute timed out"
    except Exception as e:
        result["error"] = str(e)
    return result
