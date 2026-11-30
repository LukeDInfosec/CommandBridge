"""Updatable CVE catalogue for service versions seen in nmap scans.

`service_cve.py` ships a hand-curated table of famous vulnerable versions —
always available, no network. But a static table cannot keep up, and it would
be odd to refresh software *release* data (version_catalog.py) while the CVE
knowledge behind the port/service findings never moved. This module is the
other half: a button fetches CVEs from the NVD API for the products Command
Bridge can fingerprint, caches them under ~/.config/CommandBridge, and the
scanner matches a detected version against them.

Design mirrors version_catalog.py: load()/save()/age_days()/refresh() over a
single JSON cache, refresh() runs on a worker thread and reports progress.

The cache stores, per tracked product, a list of
    {"cve", "severity", "score", "ranges": [ {start_incl, start_excl,
                                              end_incl, end_excl, exact} ]}
and match(vendor, product, version) answers which of them cover a version.

NVD's free tier is rate-limited (5 requests / 30s without an API key, 50 with
one), so refresh() paces itself and accepts an optional key via the
CB_NVD_API_KEY environment variable.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CATALOGUE = Path.home() / ".config" / "CommandBridge" / "cve_catalog.json"

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"

#: Products Command Bridge fingerprints from nmap output, with the NVD CPE
#: coordinates to pull CVEs for. part is a/o/h (application/os/hardware).
#: Adding a product is one row here plus (optionally) a service_cve entry.
TRACKED = (
    {"name": "MikroTik RouterOS", "part": "o", "vendor": "mikrotik", "product": "routeros"},
    {"name": "OpenSSH",           "part": "a", "vendor": "openbsd",  "product": "openssh"},
    {"name": "Apache httpd",      "part": "a", "vendor": "apache",   "product": "http_server"},
    {"name": "Apache Tomcat",     "part": "a", "vendor": "apache",   "product": "tomcat"},
    {"name": "nginx",             "part": "a", "vendor": "nginx",    "product": "nginx"},
    {"name": "nginx (F5)",        "part": "a", "vendor": "f5",       "product": "nginx"},
    {"name": "vsftpd",            "part": "a", "vendor": "beasts",   "product": "vsftpd"},
    {"name": "ProFTPD",           "part": "a", "vendor": "proftpd",  "product": "proftpd"},
    {"name": "Pure-FTPd",         "part": "a", "vendor": "pureftpd", "product": "pure-ftpd"},
    {"name": "Samba",             "part": "a", "vendor": "samba",    "product": "samba"},
    {"name": "Exim",              "part": "a", "vendor": "exim",     "product": "exim"},
    {"name": "Postfix",           "part": "a", "vendor": "postfix",  "product": "postfix"},
    {"name": "Dovecot",           "part": "a", "vendor": "dovecot",  "product": "dovecot"},
    {"name": "PHP",               "part": "a", "vendor": "php",      "product": "php"},
    {"name": "OpenSSL",           "part": "a", "vendor": "openssl",  "product": "openssl"},
    {"name": "Microsoft IIS",     "part": "a", "vendor": "microsoft", "product": "internet_information_services"},
    {"name": "Webmin",            "part": "a", "vendor": "webmin",   "product": "webmin"},
    {"name": "Elasticsearch",     "part": "a", "vendor": "elastic",  "product": "elasticsearch"},
    {"name": "MySQL",             "part": "a", "vendor": "oracle",   "product": "mysql"},
    {"name": "MariaDB",           "part": "a", "vendor": "mariadb",  "product": "mariadb"},
    {"name": "PostgreSQL",        "part": "a", "vendor": "postgresql", "product": "postgresql"},
    {"name": "Redis",             "part": "a", "vendor": "redis",    "product": "redis"},
    {"name": "MongoDB",           "part": "a", "vendor": "mongodb",  "product": "mongodb"},
    {"name": "Jenkins",           "part": "a", "vendor": "jenkins",  "product": "jenkins"},
    {"name": "Lighttpd",          "part": "a", "vendor": "lighttpd", "product": "lighttpd"},
)


# ── version helpers (shared shape with service_cve) ──────────────────────────

def version_tuple(v: str):
    m = re.match(r"\d+(?:\.\d+)*", (v or "").strip())
    if not m:
        return ()
    return tuple(int(n) for n in m.group(0).split("."))[:5]


def _vle(a, b):   # a <= b, both tuples
    return a <= b


# ── the cache on disk ────────────────────────────────────────────────────────

def load():
    try:
        with open(CATALOGUE, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("products"), dict):
            return data
    except Exception:                                   # noqa: BLE001
        pass
    return {"updated": 0, "products": {}}


def save(data):
    CATALOGUE.parent.mkdir(parents=True, exist_ok=True)
    with open(CATALOGUE, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=0, sort_keys=True)
    return CATALOGUE


def age_days(data=None):
    data = data or load()
    stamp = data.get("updated") or 0
    return None if not stamp else (time.time() - stamp) / 86400.0


def cve_count(data=None):
    data = data or load()
    return sum(len(v) for v in (data.get("products") or {}).values())


def has_data(data=None):
    return cve_count(data) > 0


# ── matching a detected version against the cache ────────────────────────────

def _range_covers(rng, vt):
    """Does version-tuple vt fall inside one stored range dict?"""
    exact = rng.get("exact")
    if exact:
        return version_tuple(exact) == vt
    bounded = False
    if rng.get("start_incl"):
        bounded = True
        if not _vle(version_tuple(rng["start_incl"]), vt):
            return False
    if rng.get("start_excl"):
        bounded = True
        if not (version_tuple(rng["start_excl"]) < vt):
            return False
    if rng.get("end_incl"):
        bounded = True
        if not _vle(vt, version_tuple(rng["end_incl"])):
            return False
    if rng.get("end_excl"):
        bounded = True
        if not (vt < version_tuple(rng["end_excl"])):
            return False
    # A wildcard CPE with no bounds means "all versions"; that is too broad to
    # assert from a banner, so only a bounded or exact range counts.
    return bounded


def match(vendor, product, version, data=None):
    """CVEs in the cache whose range covers (vendor/product, version).

    Returns a list of {"cve", "severity", "score"} sorted worst-first. vendor
    may be "" to match on the product token across any vendor.
    """
    data = data or load()
    products = data.get("products") or {}
    vt = version_tuple(version)
    if not vt:
        return []
    keys = []
    if vendor:
        keys.append(f"{vendor.lower()}:{product.lower()}")
    # Also try any vendor with this product token (nmap's CPE vendor sometimes
    # differs from NVD's, e.g. the F5/nginx split).
    for k in products:
        if k.split(":", 1)[-1] == product.lower() and k not in keys:
            keys.append(k)
    hits = {}
    for key in keys:
        for rec in products.get(key, []):
            for rng in rec.get("ranges", []):
                try:
                    if _range_covers(rng, vt):
                        hits[rec["cve"]] = rec
                        break
                except Exception:                       # noqa: BLE001
                    continue
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "": 4}
    return sorted(
        ({"cve": r["cve"], "severity": r.get("severity", ""),
          "score": r.get("score")} for r in hits.values()),
        key=lambda h: (order.get(h["severity"], 9), h["cve"]))


# ── fetching from NVD ────────────────────────────────────────────────────────

def _severity_of(cve_obj):
    metrics = cve_obj.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        if rows:
            data = rows[0].get("cvssData") or {}
            sev = (data.get("baseSeverity")
                   or rows[0].get("baseSeverity") or "")
            score = data.get("baseScore")
            if sev:
                return sev.upper(), score
            # CVSS v2 has no baseSeverity string — derive it from the score.
            if score is not None:
                s = float(score)
                sev = ("CRITICAL" if s >= 9 else "HIGH" if s >= 7
                       else "MEDIUM" if s >= 4 else "LOW")
                return sev, score
    return "", None


def _ranges_for(cve_obj, product):
    """Extract the vulnerable version ranges that mention `product`."""
    out = []
    for conf in cve_obj.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for cpe in node.get("cpeMatch") or []:
                if not cpe.get("vulnerable"):
                    continue
                criteria = cpe.get("criteria", "")
                parts = criteria.split(":")
                # cpe:2.3:part:vendor:product:version:...
                if len(parts) < 6 or parts[4].lower() != product.lower():
                    # parts[4] is product when well-formed 2.3 CPE
                    if product.lower() not in criteria.lower():
                        continue
                ver_field = parts[5] if len(parts) > 5 else "*"
                rng = {}
                if cpe.get("versionStartIncluding"):
                    rng["start_incl"] = cpe["versionStartIncluding"]
                if cpe.get("versionStartExcluding"):
                    rng["start_excl"] = cpe["versionStartExcluding"]
                if cpe.get("versionEndIncluding"):
                    rng["end_incl"] = cpe["versionEndIncluding"]
                if cpe.get("versionEndExcluding"):
                    rng["end_excl"] = cpe["versionEndExcluding"]
                if not rng and ver_field not in ("*", "-", ""):
                    rng["exact"] = ver_field
                if rng:
                    out.append(rng)
    return out


def _fetch_page(virtual_match, start_index, api_key, timeout=40):
    params = {
        "virtualMatchString": virtual_match,
        "resultsPerPage": "2000",
        "startIndex": str(start_index),
    }
    url = NVD_ENDPOINT + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={
        "User-Agent": "CommandBridge-CVE-Catalogue",
    })
    if api_key:
        req.add_header("apiKey", api_key)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def refresh(report=None, products=None):
    """Pull CVEs for every tracked product into the local cache.

    `report(str)` streams progress. Returns a summary dict. Never fetches
    anything but NVD, and sends only product CPE strings — no target data.
    """
    def say(text):
        if report:
            report(text)

    api_key = os.environ.get("CB_NVD_API_KEY", "").strip()
    pace = 0.8 if api_key else 6.5         # stay under the rate limit
    targets = TRACKED if products is None else [
        t for t in TRACKED if t["name"] in products]

    say("[i] Updating CVE data from the NVD API (services.nvd.nist.gov).")
    if not api_key:
        say("    No CB_NVD_API_KEY set — pacing requests to NVD's free "
            "limit, so this takes a few minutes. Set that env var to an NVD "
            "API key to go faster.")

    data = load()
    store = data.get("products") or {}
    total_cves = 0
    failed = []

    for t in targets:
        vendor, product, part = t["vendor"], t["product"], t["part"]
        key = f"{vendor.lower()}:{product.lower()}"
        vm = f"cpe:2.3:{part}:{vendor}:{product}"
        say(f"  [*] {t['name']} ({vm}) …")
        records = {}
        start = 0
        try:
            while True:
                page = _fetch_page(vm, start, api_key)
                vulns = page.get("vulnerabilities") or []
                for item in vulns:
                    cve = item.get("cve") or {}
                    cid = cve.get("id")
                    if not cid:
                        continue
                    ranges = _ranges_for(cve, product)
                    if not ranges:
                        continue
                    sev, score = _severity_of(cve)
                    records[cid] = {
                        "cve": cid, "severity": sev,
                        "score": score, "ranges": ranges,
                    }
                total = page.get("totalResults", 0)
                start += page.get("resultsPerPage", 0) or len(vulns)
                if start >= total or not vulns:
                    break
                time.sleep(pace)
            store[key] = list(records.values())
            total_cves += len(records)
            say(f"      {len(records)} version-pinned CVEs")
        except urllib.error.HTTPError as exc:
            failed.append(t["name"])
            say(f"      [!] HTTP {exc.code} from NVD — skipped "
                f"({'rate limited, slow down' if exc.code == 403 else exc.reason})")
        except Exception as exc:                        # noqa: BLE001
            failed.append(t["name"])
            say(f"      [!] {type(exc).__name__}: {exc} — skipped")
        time.sleep(pace)

    data = {"updated": time.time(), "products": store}
    save(data)
    say(f"[i] Done — {total_cves} CVEs cached across "
        f"{len(store)} products. Saved to {CATALOGUE}.")
    return {"cves": total_cves, "products": len(store), "failed": failed}
