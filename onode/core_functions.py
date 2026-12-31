from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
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
import urllib.parse
import urllib.request

from .certificate import certificate_covers, read_certificate
from .identity import AGENT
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
                # lines with ";" are messages such as "connection timed out"
                out[rtype] = [ln.strip() for ln in proc.stdout.splitlines()
                              if ln.strip() and not ln.startswith(";")]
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
        "first_host": str(net[1] if net.num_addresses > 2 else net[0]),
        "last_host": str(net[-2] if net.num_addresses > 2 and net.version == 4 else net[-1]),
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


def resolve_target(host: str) -> Tuple[int, str]:
    """(address family, address) of a host name or IP; raises OSError."""
    info = socket.getaddrinfo(host.strip("[]"), None, 0, socket.SOCK_STREAM)
    info.sort(key=lambda x: x[0] != socket.AF_INET)     # IPv4 first
    return info[0][0], info[0][4][0]


def tcp_latency(host: str, port: int = 80, samples: int = 5, timeout: float = 2.0) -> Dict[str, Any]:
    """TCP connect latency probe (offline-friendly against localhost)."""
    result: Dict[str, Any] = {
        "host": host, "port": port, "samples": [], "avg_ms": None,
        "min_ms": None, "max_ms": None, "success": 0, "error": None,
    }
    try:
        family, ip = resolve_target(host)
    except OSError as e:
        result["error"] = f"resolve: {e}"
        return result
    result["ip"] = ip
    times = []
    for _ in range(max(1, samples)):
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            s.connect((ip, port))
            ms = (time.perf_counter() - t0) * 1000.0
            times.append(ms)
            result["samples"].append({"ok": True, "ms": round(ms, 2)})
            result["success"] += 1
        except Exception as e:
            result["samples"].append({"ok": False, "error": str(e)})
        finally:
            try: s.close()
            except Exception: pass
    if not times:
        result["error"] = f"no connection to {host}:{port} ({result['samples'][-1]['error']})"
    else:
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
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) != 0:
                return port, False, ""
        # Port open — attempt banner grab on a fresh socket
        banner_str = ""
        try:
            with socket.socket(family, socket.SOCK_STREAM) as b:
                b.settimeout(1.2)
                b.connect((host, port))
                b.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                raw = b.recv(256)
                banner_str = raw.decode("utf-8", errors="replace") \
                               .strip().replace("\r", "").split("\n")[0][:70]
                banner_str = "".join(c if c.isprintable() else "?" for c in banner_str)
        except Exception:
            pass
        return port, True, banner_str
    except Exception:
        return port, False, ""


def parse_ports(text: str) -> List[int]:
    """'22,80,8000-8100' → sorted port numbers; raises ValueError."""
    ports = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        lo, hi = (int(m.group(1)), int(m.group(2) or m.group(1))) if m else (0, 0)
        if not 1 <= lo <= hi <= 65535:
            raise ValueError(f"not a port or range (1-65535): {part}")
        ports.update(range(lo, hi + 1))
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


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

    pool = ThreadPoolExecutor(max_workers=max_workers)
    try:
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
    finally:
        # after Ctrl+C the waiting ports are dropped instead of scanned
        pool.shutdown(wait=True, cancel_futures=True)
    return sorted(results, key=lambda x: x["port"])


# ── SSL / TLS ─────────────────────────────────────────────────────────────

def ssl_info(host: str, port: int = 443, timeout: float = 5.0) -> Dict:
    result: Dict = {"host": host, "port": port, "error": None}
    name = host.strip("[]")
    try:
        # The certificate is read without judging it, the trust is asked separately
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((name, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=name) as ssock:
                cert   = read_certificate(ssock.getpeercert(binary_form=True))
                cipher = ssock.cipher()
                ver    = ssock.version()
        days = (cert["not_after"] - datetime.now(timezone.utc)).days
        result.update({
            "subject_cn":  cert["subject"].get("CN", ""),
            "subject_org": cert["subject"].get("O", ""),
            "issuer_org":  cert["issuer"].get("O", ""),
            "issuer_cn":   cert["issuer"].get("CN", ""),
            "issuer_country": cert["issuer"].get("C", ""),
            "not_before":  cert["not_before"].strftime("%Y-%m-%d %H:%M:%S UTC"),
            "not_after":   cert["not_after"].strftime("%Y-%m-%d %H:%M:%S UTC"),
            "days_left":   days,
            "san":         cert["san"][:20],
            "san_count":   len(cert["san"]),
            "tls_version": ver,
            "cipher":      cipher[0] if cipher else "",
            "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else "",
            "serial":      cert["serial"],
            "key":         cert["key"],
            "signature":   cert["signature"],
            "covers_host": certificate_covers(name, cert),
            "trusted":     _chain_trust(name, port, timeout),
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


def _chain_trust(host: str, port: int, timeout: float) -> str:
    """"yes", "no: reason" or "" when the second connection did not work."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return "yes"
    except ssl.SSLCertVerificationError as e:
        return f"no: {e.verify_message}"
    except (OSError, ValueError):
        return ""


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
    """Location of an address; "me" is the own public address."""
    own = ip == "me"
    if not own:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            try:
                ip = resolve_target(_clean_host(ip))[1]
            except OSError as e:
                return {"ip": ip, "error": f"resolve: {e}"}
    if not own and not ipaddress.ip_address(ip).is_global:
        return {"ip": ip, "error": "not a public address, it has no location"}
    path, reasons = "" if own else ip, []
    for name, url, read in (
            ("ipapi.co", f"https://ipapi.co/{path + '/' if path else ''}json/", _geo_ipapi),
            ("ipwho.is", f"https://ipwho.is/{path}", _geo_ipwhois)):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": AGENT})
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                found = read(json.loads(resp.read().decode()))
            return {**found, "source": name, "error": None}
        except urllib.error.HTTPError as e:
            reasons.append(f"{name}: HTTP {e.code}")
        except Exception as e:
            reasons.append(f"{name}: {getattr(e, 'reason', e)}")
    return {"ip": ip, "error": "; ".join(reasons)}


def _geo_ipapi(data: Dict) -> Dict:
    if data.get("error"):
        raise ValueError(data.get("reason", "API error"))
    return {
        "ip":        data.get("ip", ""),
        "city":      data.get("city", ""),
        "region":    data.get("region", ""),
        "country":   data.get("country_name", ""),
        "country_code": data.get("country_code", ""),
        "latitude":  data.get("latitude", ""),
        "longitude": data.get("longitude", ""),
        "org":       data.get("org", ""),
        "asn":       data.get("asn", ""),
        "timezone":  data.get("timezone", ""),
        "utc_offset": data.get("utc_offset", ""),
    }


def _geo_ipwhois(data: Dict) -> Dict:
    if not data.get("success"):
        raise ValueError(data.get("message", "API error"))
    net, zone = data.get("connection") or {}, data.get("timezone") or {}
    return {
        "ip":        data.get("ip", ""),
        "city":      data.get("city", ""),
        "region":    data.get("region", ""),
        "country":   data.get("country", ""),
        "country_code": data.get("country_code", ""),
        "latitude":  data.get("latitude", ""),
        "longitude": data.get("longitude", ""),
        "org":       net.get("org", ""),
        "asn":       f"AS{net['asn']}" if net.get("asn") else "",
        "timezone":  zone.get("id", ""),
        "utc_offset": zone.get("utc", ""),
    }


# ── WHOIS ─────────────────────────────────────────────────────────────────

WHOIS_NOT_FOUND = re.compile(
    r"no match|not found|no data found|no entries found|no object found|domain not registered|"
    r"status:\s*(free|available)|is available for|does not exist|nothing found|tld is not supported", re.I)


def _whois_ask(server: str, query: str, timeout: float) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall((query + "\r\n").encode("idna" if query.isascii() is False else "ascii"))
        chunks: List[bytes] = []
        while True:
            chunk = s.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    # control characters from a server must not reach the terminal
    return "".join(c if c.isprintable() or c in "\n\t" else " " for c in text.replace("\r", ""))


def _whois_server(tld: str, timeout: float) -> str:
    """The server IANA names for a top-level domain, "" when there is none."""
    for line in _whois_ask("whois.iana.org", tld, timeout).splitlines():
        if line.lower().startswith("whois:"):
            return line.split(":", 1)[1].strip()
    return ""


def _rdap_ask(domain: str, timeout: float, agent: str) -> dict:
    """RDAP replaces WHOIS at many registries; rdap.org knows where to ask."""
    request = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                     headers={"User-Agent": agent, "Accept": "application/rdap+json"})
    with urllib.request.urlopen(request, timeout=timeout) as reply:
        data = json.loads(reply.read().decode("utf-8", errors="replace"))
    dates = {e.get("eventAction"): e.get("eventDate", "") for e in data.get("events") or []}
    out = {"registrar": "", "created": dates.get("registration", ""), "updated": dates.get("last changed", ""),
           "expires": dates.get("expiration", ""), "status": ", ".join(data.get("status") or []),
           "nameservers": [n.get("ldhName", "").lower() for n in data.get("nameservers") or [] if n.get("ldhName")]}
    for entity in data.get("entities") or []:
        if "registrar" in (entity.get("roles") or []):
            for item in (entity.get("vcardArray") or ["", []])[1]:
                if item[0] == "fn":
                    out["registrar"] = str(item[3])
    return {k: v for k, v in out.items() if v}


def whois_lookup(domain: str, timeout: float = 10.0) -> Dict:
    """Registration data: WHOIS server of the registry, else RDAP."""
    domain = _clean_host(domain).lower()
    result: Dict = {"domain": domain, "raw": "", "error": None}
    if "." not in domain:
        result["error"] = "not a domain name"
        return result
    reasons = []
    try:
        server = _whois_server(domain.rsplit(".", 1)[-1], timeout)
        if server:
            query = {"whois.denic.de": "-T dn " + domain, "whois.jprs.jp": domain + "/e"}.get(server, domain)
            raw = _whois_ask(server, query, timeout)
            result.update(server=server, raw=raw)
            _parse_whois(raw, result)
            if any(result.get(f) for f in ("registrar", "created", "expires", "status", "nameservers")):
                return result
            reasons.append(f"{server}: no such domain" if WHOIS_NOT_FOUND.search(raw) else f"{server}: no usable answer")
    except OSError as e:
        reasons.append(f"WHOIS: {e}")
    try:
        result.update(_rdap_ask(domain, timeout, AGENT), server="rdap.org")
        return result
    except urllib.error.HTTPError as e:
        reasons.append("RDAP: no such domain" if e.code == 404 else f"RDAP: HTTP {e.code}")
    except (OSError, ValueError) as e:
        reasons.append(f"RDAP: {getattr(e, 'reason', e)}")
    result["error"] = "; ".join(reasons)
    return result


def _parse_whois(raw: str, result: Dict) -> None:
    fields = {
        "registrar": ("registrar:", "registrar name:"),
        "created":   ("creation date:", "created:", "created on:", "registered on:", "registered:",
                      "registration time:", "[created on]", "domain registered:"),
        "updated":   ("updated date:", "last updated:", "last-changed:", "last-update:", "changed:",
                      "last modified:", "[last updated]", "last updated on:"),
        "expires":   ("registry expiry date:", "expir", "paid-till:", "[expires on]", "renewal date:"),
        "status":    ("domain status:", "status:", "state:", "[status]"),
    }
    lines = raw.splitlines()
    nameservers: List[str] = []
    for n, line in enumerate(lines):
        low = line.lower().strip()
        if low.startswith(("%", "#", ">>>")):
            continue
        for field, starts in fields.items():
            if field not in result and low.startswith(starts):
                value = re.split(r"[:\]]", line.strip(), maxsplit=1)[-1].strip()
                if not value and n + 1 < len(lines) and lines[n + 1].startswith((" ", "\t")):
                    value = lines[n + 1].strip()        # value on the next line (.uk, .nl)
                if value:
                    result[field] = value[:80]
        if low.startswith(("name server:", "nserver:", "[name server]")):
            value = re.split(r"[:\]]", line.strip(), maxsplit=1)[-1].split()
            if value and value[0].lower().rstrip(".") not in nameservers:
                nameservers.append(value[0].lower().rstrip("."))
    if nameservers:
        result["nameservers"] = nameservers


# ── HTTP HEADERS ──────────────────────────────────────────────────────────

def _all_headers(headers) -> Dict[str, str]:
    """Header name → value; repeated headers (Set-Cookie) are joined."""
    out: Dict[str, str] = {}
    for name in dict.fromkeys(headers.keys()):
        text = " | ".join(headers.get_all(name) or [])
        out[name] = "".join(c if c.isprintable() else "?" for c in text)
    return out


def http_headers(url: str, timeout: float = 8.0) -> Dict:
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
                headers={"User-Agent": AGENT}
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    result["status_code"] = resp.status
                    result["status_msg"]  = resp.reason
                    result["final_url"]   = resp.url
                    result["headers"]     = _all_headers(resp.headers)
                    break
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308):
                    loc = urllib.parse.urljoin(current_url, e.headers.get("Location", ""))
                    if not loc.startswith(("http://", "https://")):
                        result["error"] = f"redirect to {loc[:80]} not followed"
                        return result
                    if e.headers.get("Location"):
                        result["redirects"].append(
                            {"from": current_url, "to": loc, "code": e.code}
                        )
                        current_url = loc
                        continue
                result["status_code"] = e.code
                result["status_msg"]  = e.reason
                result["headers"]     = _all_headers(e.headers)
                result["final_url"]   = current_url
                break
        else:
            result["error"] = "more than 10 redirects"
    except urllib.error.URLError as e:
        result["error"] = f"URL error: {e.reason}"
    except Exception as e:
        result["error"] = str(e)
    return result


# ── TRACEROUTE ────────────────────────────────────────────────────────────

def parse_hops(text: str) -> List[Dict]:
    """Hops of traceroute, tracepath and tracert; silent hops stay as "*"."""
    hops: Dict[int, Dict] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(\d{1,3})\??:?\s+(.*)$", line)
        if not m or "LOCALHOST" in line:
            continue
        number, rest = int(m.group(1)), m.group(2)
        ip = next((w for w in re.split(r"[\s()]+", rest) if _is_ip(w)), "")
        rtt = re.search(r"<?\s*(\d+(?:\.\d+)?)\s*ms", rest)
        if not ip and "*" not in rest and "no reply" not in rest:
            continue
        if number not in hops or (ip and hops[number]["ip"] == "*"):
            hops[number] = {"hop": number, "ip": ip or "*",
                            "rtt": rtt.group(1) + " ms" if ip and rtt else "*", "ptr": "* * *"}
    return [hops[n] for n in sorted(hops)]


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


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

        result["hops"] = parse_hops(out)
        for hop in result["hops"]:
            if hop["ip"] != "*":
                try:
                    hop["ptr"] = socket.gethostbyaddr(hop["ip"])[0]
                except OSError:
                    hop["ptr"] = hop["ip"]
        if not result["hops"]:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            result["error"] = lines[-1][:120] if lines else "no answer from the traceroute command"
    except FileNotFoundError:
        result["error"] = "traceroute / tracepath not found. Install traceroute."
    except subprocess.TimeoutExpired:
        result["error"] = "Traceroute timed out"
    except Exception as e:
        result["error"] = str(e)
    return result
