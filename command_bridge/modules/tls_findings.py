"""Canonical TLS/SSL report findings.

The SSL/TLS scan gathers a lot (accepted protocol versions, every cipher suite
and its key size, certificate details). This module turns that raw data into
the exact finding names a pentest report uses, each with a fixed severity
(Low=green, Medium=orange, High=red) and copy-paste evidence.

Severities here are sensible defaults from common pentest practice; they are
data (SEVERITY on each row), so the operator changes a rating by editing one
line. Nothing is detected that the scan did not actually observe.

detect() is a pure function over already-collected data, so it is fully
testable without a network.
"""

from __future__ import annotations

import re

LOW, MEDIUM, HIGH = "LOW", "MEDIUM", "HIGH"

#: Canonical finding → (report name, default severity). Order here is also the
#: order findings are considered; output is re-sorted worst-first.
CATALOG = {
    "sslv2":           ("SSL Version 2 Detection", HIGH),
    "sslv3":           ("SSL Version 3 Detection", MEDIUM),
    "tls10_11":        ("TLS Version 1.0 / 1.1 Detection", MEDIUM),
    "poodle":          ("TLS/SSL POODLE Vulnerability", MEDIUM),
    "drown":           ("SSL DROWN Attack", HIGH),
    "heartbleed":      ("OpenSSL Heartbleed", HIGH),
    "freak":           ("SSL/TLS EXPORT_RSA <= 512bit Cipher Suites Supported "
                        "(FREAK)", HIGH),
    "anon_ciphers":    ("SSL Anonymous Cipher Suites Supported", HIGH),
    "rc4":             ("TLS/SSL Server Supports RC4 Cipher Algorithms", MEDIUM),
    "lucky13":         ("Lucky13", LOW),
    "weak_ciphers":    ("SSL Weak Cipher Suites Supported", MEDIUM),
    "static_key":      ("TLS/SSL Static Key Ciphers", LOW),
    "renegotiation":   ("SSL/TLS Renegotiation Handshakes MiTM Plaintext Data "
                        "Injection", MEDIUM),
    "cert_expired":    ("Expired SSL Certificate", MEDIUM),
    "expires_soon":    ("TLS Certificate Expires Soon (<30 days)", LOW),
    "long_expiry":     ("Long Expiry on SSL Certificate", LOW),
    "self_signed":     ("Self Signed SSL Certificate", MEDIUM),
    "untrusted":       ("SSL Certificate Cannot Be Trusted", MEDIUM),
    "incomplete_chain": ("Incomplete TLS Certification Chain", LOW),
    "weak_rsa_key":    ("SSL Certificate Chain Contains RSA Keys Less Than 2048 "
                        "Bits", MEDIUM),
    "weak_hash":       ("SSL Certificate Signed with Weak Hashing Algorithm",
                        MEDIUM),
    "wildcard":        ("Wildcard SSL Certificate In Use", LOW),
    "hardcoded_keys":  ("SSL/TLS Certificate with known Hard Coded Private Keys",
                        HIGH),
}

_RANK = {HIGH: 0, MEDIUM: 1, LOW: 2}


# ── cipher classification ────────────────────────────────────────────────────

def _is_cbc(name):      return "CBC" in name.upper()
def _is_rc4(name):      return "RC4" in name.upper()
def _is_anon(name):
    u = name.upper()
    return "ANON" in u or "_ADH_" in u or "ADH-" in u or "AECDH" in u
def _is_export(name):
    u = name.upper()
    return "EXPORT" in u or "_EXP_" in u or "EXP-" in u or "EXP1024" in u
def _is_null(name):     return "NULL" in name.upper()
def _is_des(name):
    u = name.upper()
    # DES and 3DES (Sweet32) are both weak by modern standards.
    return "DES" in u
def _is_static_key(name):
    # Forward secrecy comes only from (EC)DHE. A classic suite with "WITH" and
    # no DHE/ECDHE uses a static key exchange (RSA/DH/ECDH/PSK). TLS 1.3 suites
    # have no "WITH" and are always ephemeral, so they are excluded.
    u = name.upper()
    return "WITH" in u and "DHE" not in u        # 'DHE' also matches ECDHE


def _weak_cipher(name, bits):
    u = name.upper()
    return (_is_rc4(name) or _is_des(name) or _is_null(name) or _is_export(name)
            or "MD5" in u or _is_anon(name) or (bits and 0 < bits < 128))


def _evidence(suites):
    return "\n".join(f"    {s}" for s in sorted(suites))


def _cert_header(cert):
    """The observed certificate facts, as copy-paste report evidence."""
    lines = []
    where = cert.get("host")
    if where:
        port = cert.get("port")
        lines.append(f"    Host:    {where}" + (f":{port}" if port else ""))
    if cert.get("subject"):
        lines.append(f"    Subject: {cert['subject']}")
    if cert.get("issuer"):
        lines.append(f"    Issuer:  {cert['issuer']}")
    if cert.get("not_after"):
        lines.append(f"    Expires: {cert['not_after']}")
    if cert.get("sig_hash"):
        lines.append(f"    Signature hash: {cert['sig_hash']}")
    kt, ksz = cert.get("key_type"), cert.get("key_size")
    if kt and ksz:
        lines.append(f"    Key:     {kt} {ksz}-bit")
    return "\n".join(lines)


def _trust_line(cert):
    """The exact trust-validation error from the CA stores, if captured."""
    err = cert.get("trust_error")
    return f"\n    Validation error: {err}" if err else ""


def _chain_block(cert):
    """The certificate chain the server actually presented, subject by subject."""
    subjects = cert.get("chain_subjects") or []
    if not subjects:
        return ""
    out = [f"\n    Chain presented by the server ({len(subjects)} cert(s)):"]
    for i, s in enumerate(subjects):
        role = "leaf" if i == 0 else ("root" if i == len(subjects) - 1
                                      else "intermediate")
        out.append(f"      [{i}] ({role}) {s}")
    return "\n".join(out)


# ── detection ────────────────────────────────────────────────────────────────

def detect(accepted, ciphers, cert=None, extras=None):
    """Return canonical findings from scan data.

    accepted : iterable of version labels present, e.g. {"SSL 3.0","TLS 1.2"}.
    ciphers  : {cipher_name: key_size_bits} across all versions.
    cert     : dict with keys (all optional): expired(bool), days_left(int),
               key_type(str), key_size(int), self_signed(bool),
               chain_trusted(bool), incomplete_chain(bool), sig_hash(str),
               wildcard(bool), validity_days(int), empty_chain(bool).
    extras   : dict with keys (optional): heartbleed(bool),
               insecure_renegotiation(bool).

    Returns [{key, name, severity, evidence}] sorted High→Low.
    """
    accepted = set(accepted or [])
    ciphers = dict(ciphers or {})
    cert = cert or {}
    extras = extras or {}
    out = []

    def add(key, evidence=""):
        name, sev = CATALOG[key]
        out.append({"key": key, "name": name, "severity": sev,
                    "evidence": evidence})

    names = list(ciphers.keys())

    # ── protocol versions ────────────────────────────────────────────────────
    if "SSL 2.0" in accepted:
        add("sslv2", "SSLv2 was accepted by the server.")
        add("drown", "SSLv2 is enabled; any server sharing this certificate's "
                     "RSA key allows cross-protocol decryption of TLS sessions "
                     "(CVE-2016-0800).")
    if "SSL 3.0" in accepted:
        add("sslv3", "SSLv3 was accepted by the server.")
        cbc = [n for n in names if _is_cbc(n)]
        if cbc:
            add("poodle", "SSLv3 is enabled with CBC cipher suites, which are "
                          "vulnerable to the padding-oracle (POODLE, "
                          "CVE-2014-3566):\n" + _evidence(cbc))
    if "TLS 1.0" in accepted or "TLS 1.1" in accepted:
        vers = [v for v in ("TLS 1.0", "TLS 1.1") if v in accepted]
        add("tls10_11", "Deprecated protocol(s) accepted: " + ", ".join(vers))

    # ── cipher findings ──────────────────────────────────────────────────────
    freak = [n for n in names if _is_export(n) and "RSA" in n.upper()]
    if freak:
        add("freak", "Export-grade RSA cipher suites (<=512-bit) are "
                     "supported, enabling the FREAK downgrade (CVE-2015-0204):"
                     "\n" + _evidence(freak))
    anon = [n for n in names if _is_anon(n)]
    if anon:
        add("anon_ciphers", "Anonymous (no certificate authentication) cipher "
                            "suites are supported, allowing MitM:\n"
                            + _evidence(anon))
    rc4 = [n for n in names if _is_rc4(n)]
    if rc4:
        add("rc4", "RC4 cipher suites are supported (biased keystream, "
                   "CVE-2013-2566 / Bar-Mitzvah):\n" + _evidence(rc4))
    # Lucky13 is about otherwise-sound AES-CBC suites. A suite that is ALSO
    # genuinely weak (RC4 / DES / 3DES / NULL / EXPORT / anon / <128-bit)
    # belongs to the weak-cipher finding instead, so it is never counted
    # under both. This keeps the two findings from listing the same suite.
    weak = [n for n in names if _weak_cipher(n, ciphers.get(n, 0))]
    cbc = [n for n in names if _is_cbc(n) and n not in set(weak)]
    if cbc:
        add("lucky13", "CBC-mode cipher suites are supported and are subject "
                       "to the Lucky-13 timing attack (CVE-2013-0169):\n"
                       + _evidence(cbc))
    if weak:
        add("weak_ciphers", "Weak cipher suites (RC4 / DES / 3DES / NULL / "
                            "EXPORT / MD5 / <128-bit) are supported:\n"
                            + _evidence(weak))
    static = [n for n in names if _is_static_key(n)]
    if static:
        add("static_key", "Cipher suites without forward secrecy (static "
                          "RSA/DH key exchange) are supported — one key "
                          "compromise decrypts all past sessions:\n"
                          + _evidence(static))

    # ── renegotiation (from sslyze) ─────────────────────────────────────────
    if extras.get("insecure_renegotiation"):
        add("renegotiation", "The server accepts insecure client-initiated / "
                             "unsecured renegotiation (CVE-2009-3555), "
                             "permitting MitM plaintext injection.")
    if extras.get("heartbleed"):
        add("heartbleed", "The server is vulnerable to Heartbleed "
                          "(CVE-2014-0160) — heap memory (keys, cookies, "
                          "credentials) can be read remotely.")

    # ── certificate findings ─────────────────────────────────────────────────
    if cert:
        # Shared, copy-paste cert header so every certificate finding carries
        # the actual observed values (host, subject, issuer, expiry) rather
        # than a generic sentence.
        hdr = _cert_header(cert)
        days = cert.get("days_left")
        if cert.get("expired") or (days is not None and days < 0):
            when = f" {abs(days)} days ago" if days is not None else ""
            add("cert_expired",
                f"The certificate has expired{when}.\n{hdr}")
        elif days is not None and 0 <= days < 30:
            add("expires_soon",
                f"The certificate expires in {days} days.\n{hdr}")
        if cert.get("validity_days") and cert["validity_days"] > 398:
            add("long_expiry",
                f"The certificate's validity period is {cert['validity_days']} "
                f"days (> 398), exceeding the CA/Browser Forum maximum.\n{hdr}")
        if cert.get("self_signed"):
            add("self_signed",
                "The certificate is self-signed (subject == issuer) and is "
                "not trusted by browsers or operating systems.\n" + hdr
                + _trust_line(cert))
        elif cert.get("chain_trusted") is False:
            add("untrusted",
                "The certificate chain could not be validated against the "
                "trusted CA stores.\n" + hdr + _trust_line(cert)
                + _chain_block(cert))
        if cert.get("incomplete_chain"):
            add("incomplete_chain",
                "The server did not present the intermediate certificate(s) "
                "needed to build a complete chain to a trusted root.\n"
                + hdr + _chain_block(cert))
        ks = cert.get("key_size")
        if cert.get("key_type", "").upper().find("RSA") >= 0 and ks and ks < 2048:
            add("weak_rsa_key",
                f"The certificate uses a {ks}-bit RSA key (< 2048 bits).\n{hdr}")
        sig = (cert.get("sig_hash") or "").lower()
        if sig and any(w in sig for w in ("md5", "md2", "sha1")):
            add("weak_hash",
                f"The certificate is signed with a weak hashing algorithm "
                f"({cert.get('sig_hash')}).\n{hdr}")
        if cert.get("wildcard"):
            add("wildcard",
                "A wildcard certificate (*.domain) is in use; a key compromise "
                "affects every covered subdomain.\n" + hdr)

    out.sort(key=lambda f: (_RANK.get(f["severity"], 9), f["name"]))
    return out


def tag(severity):
    return {HIGH: "[HIGH]", MEDIUM: "[MEDIUM]", LOW: "[LOW]"}.get(severity,
                                                                  "[MEDIUM]")
