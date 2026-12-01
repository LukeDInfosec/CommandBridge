#!/usr/bin/env python3
"""Updatable NVD CVE catalogue — parsing and version-range matching.

The network fetch runs on the operator's box; what is tested here is the part
that must be right regardless: turning NVD's cpeMatch ranges into a stored
shape, and deciding whether a detected version falls inside one.
"""

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from command_bridge.modules import cve_catalog as cc   # noqa: E402

PASS = FAIL = 0


def check(label, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  \033[32m✓\033[0m {label}")
    else:
        FAIL += 1
        print(f"  \033[31m✗\033[0m {label}  (got {got!r}, wanted {want!r})")


def main():
    print("\n\033[1mParsing an NVD CVE into ranges + severity\033[0m")
    cve = {
        "id": "CVE-2024-6387",
        "metrics": {"cvssMetricV31": [
            {"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True,
             "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "8.5p1",
             "versionEndExcluding": "9.8"},
            {"vulnerable": False,     # a non-vulnerable row must be ignored
             "criteria": "cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*"},
        ]}]}]}
    ranges = cc._ranges_for(cve, "openssh")
    check("one vulnerable range is extracted", len(ranges), 1)
    check("   the lower bound is captured",
          ranges[0].get("start_incl"), "8.5p1")
    check("   the upper bound is captured",
          ranges[0].get("end_excl"), "9.8")
    check("severity comes from CVSS v3.1",
          cc._severity_of(cve), ("HIGH", 8.1))

    print("\n\033[1mCVSS v2 severity is derived from the score\033[0m")
    v2 = {"metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}}
    check("7.5 → HIGH", cc._severity_of(v2), ("HIGH", 7.5))
    v2low = {"metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 3.5}}]}}
    check("3.5 → LOW", cc._severity_of(v2low), ("LOW", 3.5))

    print("\n\033[1mVersion-range matching\033[0m")
    data = {"updated": 1, "products": {
        "openbsd:openssh": [
            {"cve": "CVE-2024-6387", "severity": "HIGH", "score": 8.1,
             "ranges": [{"start_incl": "8.5p1", "end_excl": "9.8"}]},
            {"cve": "CVE-2018-15473", "severity": "MEDIUM", "score": 5.3,
             "ranges": [{"end_excl": "7.7"}]},
        ],
        "mikrotik:routeros": [
            {"cve": "CVE-2023-30799", "severity": "CRITICAL", "score": 9.1,
             "ranges": [{"start_incl": "6.0", "end_excl": "6.49.7"}]},
        ],
        "apache:http_server": [
            {"cve": "CVE-2021-41773", "severity": "HIGH", "score": 7.5,
             "ranges": [{"exact": "2.4.49"}]},
        ],
    }}

    def cves(vendor, product, version):
        return {h["cve"] for h in cc.match(vendor, product, version, data)}

    check("OpenSSH 9.2p1 is inside the regreSSHion range",
          "CVE-2024-6387" in cves("openbsd", "openssh", "9.2p1"))
    check("OpenSSH 9.8 (== end-excluding bound) is NOT matched",
          cves("openbsd", "openssh", "9.8"), set())
    check("OpenSSH 7.5 matches the end-excluding enum bug",
          "CVE-2018-15473" in cves("openbsd", "openssh", "7.5"))
    check("OpenSSH 7.7 (== end-excluding bound) is clean",
          cves("openbsd", "openssh", "7.7"), set())
    check("RouterOS 6.45.8 is inside the range",
          "CVE-2023-30799" in cves("mikrotik", "routeros", "6.45.8"))
    check("RouterOS 7.11 is outside the 6.x range",
          cves("mikrotik", "routeros", "7.11"), set())
    check("an EXACT range matches that version only",
          "CVE-2021-41773" in cves("apache", "http_server", "2.4.49"))
    check("   and not a neighbour",
          cves("apache", "http_server", "2.4.50"), set())
    check("a vendor-agnostic lookup still finds the product",
          "CVE-2024-6387" in cves("", "openssh", "9.2"))
    check("an unknown product returns nothing",
          cves("x", "nothinghere", "1.0"), set())

    print("\n\033[1mA wildcard range with no bounds is too broad to assert\033[0m")
    wide = {"updated": 1, "products": {"v:p": [
        {"cve": "CVE-X", "severity": "HIGH",
         "ranges": [{}]}]}}
    check("an empty (all-versions) range matches nothing from a banner",
          cc.match("v", "p", "1.2.3", wide), [])

    print("\n\033[1mIncremental merge adds and updates, never removes\033[0m")
    store = {}
    counters = {"added": 0, "updated": 0}
    rec = lambda sev: {"cve": "CVE-A", "severity": sev,
                       "ranges": [{"end_excl": "2.0"}]}
    cc._merge_cve(store, "v:p", "CVE-A", rec("HIGH"), counters)
    cc._merge_cve(store, "v:p", "CVE-A", rec("HIGH"), counters)      # identical
    cc._merge_cve(store, "v:p", "CVE-A", rec("CRITICAL"), counters)  # changed
    cc._merge_cve(store, "v:p", "CVE-B",
                  {"cve": "CVE-B", "severity": "LOW", "ranges": []}, counters)
    check("two distinct CVEs were added", counters["added"], 2)
    check("   an identical re-merge is not counted as a change",
          counters["updated"], 1)
    check("   an existing CVE is updated in place",
          store["v:p"]["CVE-A"]["severity"], "CRITICAL")
    check("   and nothing is ever removed",
          sorted(store["v:p"].keys()), ["CVE-A", "CVE-B"])

    check("a modified CVE maps to the right tracked product",
          cc._cve_tracked_keys({"configurations": [{"nodes": [{"cpeMatch": [
              {"criteria": "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*"},
              {"criteria": "cpe:2.3:o:linux:linux_kernel:5:*:*:*:*:*:*:*"},
          ]}]}]}), {"nginx:nginx"})

    print("\n\033[1mBackward compatibility with old list-format caches\033[0m")
    old = {"v:p": [{"cve": "CVE-OLD", "severity": "HIGH",
                    "ranges": [{"exact": "1.0"}]}]}
    cc2 = {"added": 0, "updated": 0}
    cc._merge_cve(old, "v:p", "CVE-NEW",
                  {"cve": "CVE-NEW", "severity": "LOW",
                   "ranges": [{"exact": "2.0"}]}, cc2)
    check("an old list bucket keeps its CVE and gains the new one",
          sorted(old["v:p"].keys()), ["CVE-NEW", "CVE-OLD"])
    check("match() reads a new dict-format cache",
          "CVE-OLD" in {h["cve"] for h in cc.match(
              "v", "p", "1.0", {"updated": 1, "products": old})})

    print("\n\033[1mCache load/save round-trips\033[0m")
    tmp = Path(tempfile.mkdtemp()) / "cve_catalog.json"
    cc.CATALOGUE = tmp
    cc.save(data)
    check("count reflects what was saved", cc.cve_count(cc.load()), 4)
    check("has_data is true with records", cc.has_data(cc.load()))
    check("a missing cache is empty, not an error",
          cc.cve_count({"updated": 0, "products": {}}), 0)

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
