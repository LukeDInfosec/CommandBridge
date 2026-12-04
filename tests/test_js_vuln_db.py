#!/usr/bin/env python3
"""JS Investigator knowledge base — detection, version ranges, investigation.

The engine is only as good as these three things being right: recognising a
library + version, mapping a version to the correct CVEs, and the pattern grep
that decides whether a CVE's vulnerable usage is actually present.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from command_bridge.modules import js_vuln_db as db   # noqa: E402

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
    print("\n\033[1mLibrary + version detection\033[0m")
    check("jQuery from source banner",
          db.detect("x.js", "/*! jQuery JavaScript Library v3.3.1"),
          [("jquery", "3.3.1")])
    check("jQuery from the filename",
          db.detect("https://cdn/jquery-1.8.3.min.js", "x"),
          [("jquery", "1.8.3")])
    check("Bootstrap banner",
          db.detect("b.js", "/*! Bootstrap v3.3.7 (https://…)"),
          [("bootstrap", "3.3.7")])
    check("lodash VERSION",
          db.detect("l.js", "lodash lodash.min.js; VERSION = '4.17.10'"),
          [("lodash", "4.17.10")])
    check("a non-library file detects nothing",
          db.detect("app.js", "function hello(){ return 42; }"), [])

    print("\n\033[1mNext.js version from the bundle (like Wappalyzer)\033[0m")
    def nextver(src):
        d = db.detect_detailed("https://x/_next/static/chunks/main-a.js", src)
        hit = [h for h in d if h["library"] == "next.js"]
        return hit[0]["version"] if hit else None
    check("window.next={…version:\"15.5.28\"…}",
          nextver('window.next={router:n,emitter:e,version:"15.5.28",'
                  'appDir:true}'), "15.5.28")
    check("version before appDir",
          nextver('x={version:"14.2.3",appDir:!0,router:r}'), "14.2.3")
    check("appDir before version",
          nextver('{appDir:true,router:r,version:"13.4.19"}'), "13.4.19")
    check("presence-only when no version literal is present",
          nextver("self.__next_f=self.__next_f||[];__next_f.push([1])"), "")

    print("\n\033[1mDetection carries copy-paste proof\033[0m")
    d = db.detect_detailed("https://site/js/jquery.js",
                           "/*! jQuery JavaScript Library v3.3.1 | (c) */")
    jq = [h for h in d if h["library"] == "jquery"][0]
    check("the proof names the file it was found in",
          jq["proof_url"], "https://site/js/jquery.js")
    check("the proof snippet shows the version in context",
          "3.3.1" in jq["snippet"] and "jQuery" in jq["snippet"])
    check("a content match is marked as content (strong proof)",
          jq["where"], "content")
    uri = db.detect_detailed("https://cdn/bootstrap-3.3.7.min.js", "x")
    bs = [h for h in uri if h["library"] == "bootstrap"][0]
    check("a filename-only match records where=uri",
          bs["where"], "uri")
    check("detect() stays backward-compatible (pairs only)",
          db.detect("x.js", "/*! jQuery v3.3.1"), [("jquery", "3.3.1")])

    print("\n\033[1mVersion-range → CVE mapping\033[0m")
    def cves(lib, ver):
        return {c for v in db.bundled_vulns(lib, ver) for c in v["cves"]}
    check("jQuery 1.8.3 is affected by the <1.9 selector XSS",
          "CVE-2012-6708" in cves("jquery", "1.8.3"))
    check("jQuery 3.3.1 → prototype pollution + htmlPrefilter",
          {"CVE-2019-11358", "CVE-2020-11022"} <= cves("jquery", "3.3.1"))
    check("jQuery 3.5.1 (patched) has no bundled CVEs",
          cves("jquery", "3.5.1"), set())
    check("lodash 4.17.10 → prototype pollution (high)",
          "CVE-2019-10744" in cves("lodash", "4.17.10"))
    check("lodash 4.17.21 (patched) is clean",
          cves("lodash", "4.17.21"), set())
    check("bootstrap 3.3.7 → data-* XSS",
          "CVE-2018-14041" in cves("bootstrap", "3.3.7"))
    check("an at_or_above bound excludes older majors",
          cves("bootstrap", "3.3.7").isdisjoint({"CVE-2019-8331"}))

    print("\n\033[1mInvestigation: is the vulnerable usage present?\033[0m")
    vulnerable_app = ("function f(){ $(location.hash); "
                      "_.merge(target, JSON.parse(userInput)); "
                      "$.extend(true, {}, cfg); }")
    safe_app = "function f(){ var x = $('#static-id'); return x.length; }"

    v1, e1 = db.investigate("jquery-selector-xss", vulnerable_app)
    check("selector XSS is LIKELY when $(location.hash) is present", v1, "likely")
    check("   with an evidence snippet", bool(e1))
    v2, _ = db.investigate("jquery-selector-xss", safe_app)
    check("   and NOT observed when only a static selector is used",
          v2, "not_observed")
    check("lodash prototype pollution is likely on _.merge(user)",
          db.investigate("lodash-proto", vulnerable_app)[0], "likely")
    check("jQuery $.extend(true,…) prototype pollution is likely",
          db.investigate("jquery-extend-proto", vulnerable_app)[0], "likely")
    check("htmlPrefilter XSS is not observed here",
          db.investigate("jquery-htmlprefilter-xss", vulnerable_app)[0],
          "not_observed")
    check("a vuln with no pattern set returns 'manual'",
          db.investigate(None, vulnerable_app)[0], "manual")

    print("\n\033[1mOSV severity from CVSS vectors\033[0m")
    def sev(vec):
        return db._osv_severity({"severity": [{"type": "CVSS_V3",
                                               "score": vec}]})
    check("a 9.8 vector is Critical",
          sev("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "CRITICAL")
    check("a 7.5 vector is High",
          sev("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), "HIGH")
    check("a low vector is Low",
          sev("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), "LOW")
    check("a clean GHSA label still wins",
          db._osv_severity({"database_specific": {"severity": "MODERATE"}}),
          "MEDIUM")

    print("\n\033[1mAuthoritative cross-check links\033[0m")
    links = dict(db.advisory_links("next.js", "15.5.28"))
    check("Snyk link points at the exact npm version",
          links.get("Snyk"),
          "https://security.snyk.io/package/npm/next/15.5.28")
    check("an OSV link is offered too", "OSV" in links)

    print("\n\033[1mOutdated detection + CVE typing\033[0m")
    check("an older version is outdated", db.is_outdated("3.1.1", "5.3.3"))
    check("the latest version is not outdated",
          db.is_outdated("5.3.3", "5.3.3"), False)
    check("an unknown latest is never called outdated",
          db.is_outdated("3.1.1", ""), False)
    check("XSS is typed", db.cve_type("reflected cross-site scripting"), "XSS")
    check("request smuggling is typed",
          db.cve_type("HTTP request smuggling"), "HTTP Request Smuggling")
    check("prototype pollution is typed",
          db.cve_type("prototype pollution"), "Prototype Pollution")
    # latest_version without touching the network.
    import urllib.request as _ur
    db._LATEST_CACHE.clear()

    class _Resp:
        def __init__(self, body):
            self._b = body
        def read(self):
            return self._b
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    _orig = _ur.urlopen
    _ur.urlopen = lambda *a, **k: _Resp(b'{"version":"3.7.1"}')
    try:
        check("latest_version reads the npm registry version",
              db.latest_version("jquery"), "3.7.1")
        check("and caches it", db._LATEST_CACHE.get("jquery"), "3.7.1")
    finally:
        _ur.urlopen = _orig
        db._LATEST_CACHE.clear()

    print("\n\033[1mOSV plumbing (no network needed)\033[0m")
    check("every bundled library maps to an OSV package name",
          all(lib in db.OSV_PACKAGE for lib in db.DETECTORS))
    check("osv_query degrades to [] when offline (no raise)",
          isinstance(db.osv_query("jquery", "1.8.3", timeout=1), list))
    check("the UI autocomplete list is non-empty", len(db.library_names()) > 10)

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
