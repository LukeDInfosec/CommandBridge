#!/usr/bin/env python3
"""Runtime version probe: read window.<lib>.version from the live page, and
prove that authenticated scope reveals libraries unauthenticated scope misses.

This is the Wappalyzer-style ground truth the static crawler cannot get
(window.next.version only exists after the page's JS runs). It uses headless
Chromium via Playwright — the same engine the Active Scanner already bundles —
so if that is unavailable the probe degrades to nothing and this test skips the
browser checks rather than failing.
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASS = FAIL = 0


def check(label, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  \033[32m✓\033[0m {label}")
    else:
        FAIL += 1
        print(f"  \033[31m✗\033[0m {label}  (got {got!r}, wanted {want!r})")


# A page that sets several library globals the way a real app does, plus one
# library (Highcharts) that only loads when a session cookie is present — the
# authenticated-scope case.
PAGE = b"""<!doctype html><html><head><script>
window.next = { router:{}, emitter:{}, version:"15.5.28" };
window.jQuery = function(){}; window.jQuery.fn = { jquery:"3.6.0" };
window.THREE = { REVISION:"158" };
window._ = { VERSION:"4.17.21" };
</script></head><body>
<div ng-version="17.1.2"></div>
<script>
if (document.cookie.indexOf("sid=secret") > -1) {
  window.Highcharts = { version:"10.3.3" };
}
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(PAGE)


def main():
    from command_bridge.modules import js_runtime, js_vuln_db as db

    print("\n\033[1mThe probe table lines up with the detectors\033[0m")
    probes = db.runtime_probe_expressions()
    check("Next.js has a runtime accessor (window.next.version)",
          "next.js" in probes and "next.version" in probes["next.js"])
    check("every runtime-probe id is a real detector id",
          all(k in db.DETECTORS for k in probes))
    check("filtering to a subset works",
          set(db.runtime_probe_expressions(["jquery", "nope"])), {"jquery"})

    if not js_runtime.available():
        print("\n[i] Playwright not available — skipping the live browser "
              "checks (the probe degrades to nothing, which is the point).")
        print(f"\n{PASS} passed, {FAIL} failed")
        return 1 if FAIL else 0

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}/"

    print("\n\033[1mVersions read from the running page\033[0m")
    unauth = js_runtime.probe_versions(url, report=lambda m: None)
    check("Next.js version is read at runtime (window.next.version)",
          unauth.get("next.js"), "15.5.28")
    check("jQuery via jQuery.fn.jquery", unauth.get("jquery"), "3.6.0")
    check("Angular via the ng-version attribute", unauth.get("angular"),
          "17.1.2")
    check("three.js via THREE.REVISION", unauth.get("three.js"), "158")
    check("lodash via _.VERSION", unauth.get("lodash"), "4.17.21")

    print("\n\033[1mAuthenticated scope reveals more\033[0m")
    check("Highcharts is NOT seen without the session",
          "highcharts" in unauth, False)
    auth = js_runtime.probe_versions(url, cookies={"sid": "secret"},
                                     report=lambda m: None)
    check("Highcharts IS seen once authenticated (the auth-gated library)",
          auth.get("highcharts"), "10.3.3")
    check("and the authenticated pass still sees everything the first did",
          auth.get("next.js"), "15.5.28")

    server.shutdown()
    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
