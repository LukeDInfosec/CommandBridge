#!/usr/bin/env python3
"""Canonical TLS/SSL report findings — taxonomy, detection, severities.

These findings go straight into a pentest report, so the thing under test is
that each observation produces the EXACT report title at the agreed severity,
with evidence, and that nothing is invented from data the scan did not see.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from command_bridge.modules import tls_findings as tf   # noqa: E402

PASS = FAIL = 0


def check(label, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  \033[32m✓\033[0m {label}")
    else:
        FAIL += 1
        print(f"  \033[31m✗\033[0m {label}  (got {got!r}, wanted {want!r})")


def by_key(findings):
    return {f["key"]: f for f in findings}


def main():
    print("\n\033[1mProtocol-version findings\033[0m")
    f = by_key(tf.detect({"SSL 2.0", "TLS 1.2"}, {}))
    check("SSLv2 → 'SSL Version 2 Detection' (High)",
          f.get("sslv2", {}).get("name") == "SSL Version 2 Detection"
          and f["sslv2"]["severity"] == tf.HIGH)
    check("SSLv2 also raises DROWN (High)",
          f.get("drown", {}).get("severity") == tf.HIGH)
    f = by_key(tf.detect({"SSL 3.0"}, {"TLS_RSA_WITH_AES_128_CBC_SHA": 128}))
    check("SSLv3 → 'SSL Version 3 Detection' (Medium)",
          f.get("sslv3", {}).get("severity") == tf.MEDIUM)
    check("SSLv3 + CBC → POODLE (Medium)",
          f.get("poodle", {}).get("name") == "TLS/SSL POODLE Vulnerability"
          and f["poodle"]["severity"] == tf.MEDIUM)
    check("SSLv3 with no CBC suite does NOT raise POODLE",
          "poodle" not in by_key(tf.detect({"SSL 3.0"},
                                 {"TLS_AES_128_GCM_SHA256": 128})))
    f = by_key(tf.detect({"TLS 1.0", "TLS 1.1", "TLS 1.2"}, {}))
    check("TLS 1.0/1.1 → single 'TLS Version 1.0 / 1.1 Detection' (Medium)",
          f.get("tls10_11", {}).get("name") == "TLS Version 1.0 / 1.1 Detection"
          and f["tls10_11"]["severity"] == tf.MEDIUM)
    check("a TLS 1.2/1.3-only server raises no protocol finding",
          tf.detect({"TLS 1.2", "TLS 1.3"}, {}) == [])

    print("\n\033[1mCipher-suite findings\033[0m")
    f = by_key(tf.detect(set(), {
        "TLS_ECDH_anon_WITH_AES_128_CBC_SHA": 128,         # anon + CBC
        "TLS_RSA_EXPORT_WITH_RC4_40_MD5": 40,              # export+RSA+RC4+MD5
        "TLS_RSA_WITH_AES_128_CBC_SHA": 128,               # sound AES-CBC
        "TLS_RSA_WITH_AES_256_GCM_SHA384": 256,            # static key, strong
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": 128,      # clean, ephemeral
    }))
    check("anonymous suite → 'SSL Anonymous Cipher Suites Supported' (High)",
          f.get("anon_ciphers", {}).get("severity") == tf.HIGH)
    check("export RSA suite → FREAK (High)",
          f.get("freak", {}).get("severity") == tf.HIGH)
    check("RC4 suite → RC4 finding (Medium)",
          f.get("rc4", {}).get("severity") == tf.MEDIUM)
    check("a sound AES-CBC suite → Lucky13 (Low)",
          f.get("lucky13", {}).get("severity") == tf.LOW)
    check("Lucky13 does NOT list a suite already flagged as weak",
          "TLS_ECDH_anon_WITH_AES_128_CBC_SHA" not in f["lucky13"]["evidence"]
          and "TLS_RSA_WITH_AES_128_CBC_SHA" in f["lucky13"]["evidence"])
    check("a weak suite present → 'SSL Weak Cipher Suites Supported'",
          f.get("weak_ciphers", {}).get("name")
          == "SSL Weak Cipher Suites Supported")
    check("static-key RSA suite → 'TLS/SSL Static Key Ciphers' (Low)",
          f.get("static_key", {}).get("severity") == tf.LOW)
    check("an all-ephemeral AEAD server raises no cipher finding",
          tf.detect(set(), {
              "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": 128,
              "TLS_AES_256_GCM_SHA384": 256}) == [])

    print("\n\033[1mFrom the sslyze extras\033[0m")
    check("heartbleed extra → 'OpenSSL Heartbleed' (High)",
          by_key(tf.detect(set(), {}, extras={"heartbleed": True}))
          .get("heartbleed", {}).get("severity") == tf.HIGH)
    check("renegotiation extra → MiTM injection finding (Medium)",
          by_key(tf.detect(set(), {}, extras={"insecure_renegotiation": True}))
          .get("renegotiation", {}).get("severity") == tf.MEDIUM)

    print("\n\033[1mCertificate findings\033[0m")
    check("expired cert → 'Expired SSL Certificate' (Medium)",
          by_key(tf.detect(set(), {}, cert={"expired": True, "days_left": -5}))
          .get("cert_expired", {}).get("severity") == tf.MEDIUM)
    check("days_left 10 → 'TLS Certificate Expires Soon' (Low)",
          by_key(tf.detect(set(), {}, cert={"days_left": 10}))
          .get("expires_soon", {}).get("severity") == tf.LOW)
    check("validity 730d → 'Long Expiry on SSL Certificate' (Low)",
          by_key(tf.detect(set(), {}, cert={"days_left": 200,
                                            "validity_days": 730}))
          .get("long_expiry", {}).get("severity") == tf.LOW)
    check("self-signed → 'Self Signed SSL Certificate' (Medium)",
          by_key(tf.detect(set(), {}, cert={"self_signed": True}))
          .get("self_signed", {}).get("severity") == tf.MEDIUM)
    check("untrusted chain (not self-signed) → 'Cannot Be Trusted'",
          by_key(tf.detect(set(), {}, cert={"self_signed": False,
                                            "chain_trusted": False}))
          .get("untrusted", {}).get("name") == "SSL Certificate Cannot Be Trusted")
    check("incomplete chain → 'Incomplete TLS Certification Chain' (Low)",
          by_key(tf.detect(set(), {}, cert={"incomplete_chain": True}))
          .get("incomplete_chain", {}).get("severity") == tf.LOW)
    check("1024-bit RSA → 'RSA Keys Less Than 2048 Bits' (Medium)",
          by_key(tf.detect(set(), {}, cert={"key_type": "RSA",
                                            "key_size": 1024}))
          .get("weak_rsa_key", {}).get("severity") == tf.MEDIUM)
    check("a 2048-bit RSA key raises no weak-key finding",
          "weak_rsa_key" not in by_key(tf.detect(set(), {},
              cert={"key_type": "RSA", "key_size": 2048})))
    check("SHA-1 signature → 'Signed with Weak Hashing Algorithm' (Medium)",
          by_key(tf.detect(set(), {}, cert={"sig_hash": "sha1"}))
          .get("weak_hash", {}).get("severity") == tf.MEDIUM)
    check("wildcard cert → 'Wildcard SSL Certificate In Use' (Low)",
          by_key(tf.detect(set(), {}, cert={"wildcard": True}))
          .get("wildcard", {}).get("severity") == tf.LOW)

    print("\n\033[1mOrdering, tags, and invariants\033[0m")
    out = tf.detect({"SSL 2.0", "SSL 3.0", "TLS 1.0"},
                    {"TLS_ECDH_anon_WITH_AES_128_CBC_SHA": 128},
                    cert={"wildcard": True, "sig_hash": "sha256"})
    ranks = [tf._RANK[f["severity"]] for f in out]
    check("findings are sorted worst-first", ranks == sorted(ranks))
    check("every finding carries evidence text",
          all(f["evidence"] for f in out))
    check("every finding title is a real catalog name",
          all(f["name"] == tf.CATALOG[f["key"]][0] for f in out))
    check("tag() maps severities to coloured labels",
          (tf.tag(tf.HIGH), tf.tag(tf.MEDIUM), tf.tag(tf.LOW))
          == ("[HIGH]", "[MEDIUM]", "[LOW]"))
    check("hardcoded_keys is in the catalog but never auto-detected",
          "hardcoded_keys" in tf.CATALOG
          and "hardcoded_keys" not in by_key(out))
    check("nothing is produced from an empty scan",
          tf.detect(set(), {}, cert={}, extras={}) == [])

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
