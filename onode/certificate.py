from __future__ import annotations

from datetime import datetime, timezone
import ipaddress

# ═══════════════════════════════════════════════════════════════
# CERTIFICATE READER
# ═══════════════════════════════════════════════════════════════


SIGNATURE_OIDS = {
    "2a864886f70d010104": "md5WithRSA",      "2a864886f70d010105": "sha1WithRSA",
    "2a864886f70d01010b": "sha256WithRSA",   "2a864886f70d01010c": "sha384WithRSA",
    "2a864886f70d01010d": "sha512WithRSA",   "2a864886f70d01010a": "RSA-PSS",
    "2a8648ce3d0401":     "sha1WithECDSA",   "2a8648ce3d040302":   "sha256WithECDSA",
    "2a8648ce3d040303":   "sha384WithECDSA", "2a8648ce3d040304":   "sha512WithECDSA",
    "2b6570":             "Ed25519",         "2b6571":             "Ed448",
}
CURVE_OIDS = {
    "2a8648ce3d030107": "P-256", "2b81040022": "P-384",
    "2b81040023":       "P-521", "2b8104000a": "secp256k1",
}
NAME_OIDS = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O", b"\x55\x04\x06": "C"}


def _der_items(data: bytes) -> list:
    """Split DER bytes into (tag, content) pairs."""
    items, i = [], 0
    while i + 2 <= len(data):
        tag, length = data[i], data[i + 1]
        i += 2
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(data[i:i + n], "big")
            i += n
        items.append((tag, data[i:i + length]))
        i += length
    return items


def _der_name(name: bytes) -> dict:
    """Common name, organisation and country of a subject or issuer."""
    found = {}
    for _, rdn in _der_items(name):
        for _, attr in _der_items(rdn):
            oid, value = _der_items(attr)[:2]
            enc = "utf-16-be" if value[0] == 0x1E else "utf-8"
            text = value[1].decode(enc, errors="replace")
            found[NAME_OIDS.get(oid[1], oid[1])] = "".join(c if c.isprintable() else "?" for c in text)
    return found


def _der_time(item: tuple) -> datetime:
    tag, raw = item
    text = raw.decode("ascii")
    if tag == 0x17:                # UTCTime has a two-digit year
        text = ("20" if int(text[:2]) < 50 else "19") + text
    return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)


def _der_key(spki: bytes) -> str:
    """Public key type and size, e.g. 'RSA 2048' or 'EC P-256'."""
    algorithm, bits = _der_items(spki)[:2]
    parts = _der_items(algorithm[1])
    oid = parts[0][1].hex()
    if oid == "2a864886f70d010101":
        modulus = _der_items(_der_items(bits[1][1:])[0][1])[0][1]
        return f"RSA {int.from_bytes(modulus, 'big').bit_length()}"
    if oid == "2a8648ce3d0201":
        return "EC " + CURVE_OIDS.get(parts[1][1].hex(), "curve")
    return SIGNATURE_OIDS.get(oid, "unknown")


def _der_san(extensions: list) -> list:
    """DNS names and IP addresses the certificate is valid for."""
    names = []
    for tag, content in extensions:
        if tag != 0xA3:
            continue
        for _, ext in _der_items(_der_items(content)[0][1]):
            fields = _der_items(ext)
            if fields[0][1] != b"\x55\x1d\x11":
                continue
            for kind, value in _der_items(_der_items(fields[-1][1])[0][1]):
                if kind == 0x82:
                    text = value.decode("ascii", errors="replace")
                    names.append("DNS:" + "".join(c if c.isprintable() else "?" for c in text))
                elif kind == 0x87:
                    names.append("IP Address:" + str(ipaddress.ip_address(value)))
    return names


def read_certificate(der: bytes) -> dict:
    """Read a DER certificate.

    getpeercert() returns an empty dict when verification is off, so the
    raw certificate is parsed instead."""
    tbs, signature = _der_items(_der_items(der)[0][1])[:2]
    parts = _der_items(tbs[1])
    if parts[0][0] == 0xA0:        # optional version field
        parts = parts[1:]
    issuer, validity, subject, spki = (p[1] for p in parts[2:6])
    start, end = (_der_time(t) for t in _der_items(validity)[:2])
    return {
        "subject":     _der_name(subject),
        "issuer":      _der_name(issuer),
        "not_before":  start,
        "not_after":   end,
        "san":         _der_san(parts[6:]),
        "serial":      parts[0][1].hex().upper(),
        "key":         _der_key(spki),
        "signature":   SIGNATURE_OIDS.get(_der_items(signature[1])[0][1].hex(), "unknown"),
        "self_signed": issuer == subject,
    }


def certificate_covers(host: str, cert: dict) -> bool:
    """True when the certificate is issued for this host name or address."""
    host = host.lower().rstrip(".").strip("[]")
    names = [n.split(":", 1)[1].lower() for n in cert["san"]] or [cert["subject"].get("CN", "").lower()]
    return any(n == host or (n.startswith("*.") and host.partition(".")[2] == n[2:]) for n in names)
