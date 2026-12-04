#!/usr/bin/env python3
"""JS Investigator threading + detection safety.

This test exists because the investigator has crashed the whole application
TWICE for the same underlying reason — work done off the GUI thread, and
detector regexes that backtracked catastrophically on minified bundles. Both
are the kind of fault that a plain unit test misses and only a real run with a
Qt event loop and real (if local) HTTP exposes.

It:
  1. serves a few JavaScript files (including a nasty single-line minified blob
     with no newlines) from a local HTTP server,
  2. runs the real investigator worker on a real QThread with the event loop
     pumping,
  3. asserts it finishes without crashing, the progress slot ran on the GUI
     thread, and detection completed quickly (no regex hang).
"""

import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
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


# A single-line minified blob with NO newlines, dense with library-name tokens
# and the words "version"/"VERSION" in non-matching shapes — the exact shape
# that made the old unbounded "[^\n]*?" detectors backtrack for ~30s and hang
# the GIL (freezing the UI) before the OS killed the process.
_NASTY = ("react angular lodash underscore handlebars moment version VERSION "
          "full license Lodash Highcharts Leaflet preact gsap GreenSock "
          "__NEXT_DATA__ ") * 4000

_INDEX = ("<html><head>"
          "<link rel='stylesheet' "
          "href='/admin/vendor/bower/bootstrap/dist/css/bootstrap.min.css'>"
          "<script src='/_next/static/chunks/main-deadbeef.js'></script>"
          "<script src='/_next/static/chunks/webpack-cafef00d.js'></script>"
          "<script src='/vendor.js'></script>"
          "<script src='/app.js'></script>"
          "</head><body>ok</body></html>")

# Bootstrap discloses its version ONLY in the CSS banner, under a bower/ path
# with no version in the file name — the exact miss reported from a real test.
_BOOTSTRAP_CSS = ("/*!\n * Bootstrap v3.1.1 (http://getbootstrap.com)\n"
                  " * Copyright 2011-2014 Twitter, Inc.\n */\n"
                  ".x{color:red}")

# The framework chunk that carries the inlined version the way a real build
# does — window.next = { …, version:"15.5.28", appDir:… }.
_FRAMEWORK = (_NASTY
              + 'window.next={router:n,emitter:e,version:"15.5.28",'
                'appDir:true};')
_VENDOR = "/*! jQuery JavaScript Library v3.3.1 */ var x=1;"
_APP = "function f(){ return $(location.hash); }"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            self._send(_INDEX, "text/html")
        elif self.path.endswith("bootstrap.min.css"):
            self._send(_BOOTSTRAP_CSS, "text/css")
        elif self.path.endswith("main-deadbeef.js"):
            self._send(_NASTY, "application/javascript")
        elif self.path.endswith("webpack-cafef00d.js"):
            self._send(_FRAMEWORK, "application/javascript")
        elif self.path.endswith("vendor.js"):
            self._send(_VENDOR, "application/javascript")
        else:
            self._send(_APP, "application/javascript")


def main():
    from PyQt6.QtCore import Qt, QThread, QEventLoop, QTimer
    from PyQt6.QtWidgets import QApplication
    from command_bridge.modules import js_investigator as ji
    from command_bridge.modules import js_vuln_db as db

    print("\n\033[1mDetection is bounded (no catastrophic backtracking)\033[0m")
    t0 = time.time()
    for _ in range(3):
        db.detect("https://x/_next/static/chunks/main.js", _NASTY)
    dt = time.time() - t0
    check(f"3× detect over a {len(_NASTY)//1000}KB single line is fast "
          f"({dt:.2f}s < 8s)", dt < 8.0)
    check("Next.js is detected presence-only (no version) from the markers",
          db.detect("https://x/_next/static/chunks/m.js", _NASTY)
          and any(lib == "next.js" for lib, _ in
                  db.detect("https://x/_next/static/chunks/m.js", _NASTY)))
    check("Next.js is offered in the dropdown list", "next.js" in
          db.library_names())
    check("the expanded library set is present",
          {"preact", "svelte", "nuxt", "remix", "gsap", "three.js"}
          <= set(db.library_names()))

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}/"

    app = QApplication.instance() or QApplication(sys.argv)

    print("\n\033[1mThe worker runs to completion on a real event loop\033[0m")
    # Drive the worker exactly as the mixin does, with the SAME connection
    # types. If a GUI-thread rule were broken this is where it would abort.
    gui_thread = QThread.currentThread()
    progress_threads = []
    result_box = {}
    finished = {"done": False}

    # Deterministic 'latest' versions, so the outdated logic is tested without
    # hitting the npm registry.
    ji.db._LATEST_CACHE.clear()
    ji.db.latest_version = lambda library, timeout=10: {
        "bootstrap": "5.3.3", "jquery": "3.7.1", "next.js": ""}.get(library, "")

    # runtime=False keeps this test static-only, fast and deterministic; the
    # runtime browser probe has its own test (test_js_runtime.py).
    worker = ji._InvestigatorWorker(base, use_osv=False, runtime=False)
    thread = QThread()
    worker.moveToThread(thread)

    def on_progress(_m):
        progress_threads.append(QThread.currentThread())

    def on_finished(res):
        result_box.update(res)
        finished["done"] = True

    thread.started.connect(worker.run)
    worker.progress.connect(on_progress, Qt.ConnectionType.QueuedConnection)
    worker.finished.connect(on_finished, Qt.ConnectionType.QueuedConnection)
    worker.finished.connect(thread.quit)
    thread.start()

    loop = QEventLoop()
    timed_out = {"v": False}

    def give_up():
        timed_out["v"] = True
        loop.quit()
    guard = QTimer()
    guard.setSingleShot(True)
    guard.timeout.connect(give_up)
    guard.start(40_000)

    def poll():
        if finished["done"]:
            loop.quit()
    tick = QTimer()
    tick.timeout.connect(poll)
    tick.start(50)
    loop.exec()

    thread.quit()
    thread.wait(3000)
    server.shutdown()

    check("the investigation finished without timing out", timed_out["v"],
          False)
    check("it completed (finished signal delivered)", finished["done"])
    check("every progress update arrived on the GUI thread (not the worker)",
          progress_threads and all(t is gui_thread for t in progress_threads))
    libraries = result_box.get("libraries", [])
    libs = {l["library"] for l in libraries}
    check("jQuery 3.3.1 was fingerprinted from the vendor file",
          "jquery" in libs)
    check("Next.js was fingerprinted from the bundle", "next.js" in libs)
    nextjs = next((l for l in libraries if l["library"] == "next.js"), {})
    check("Next.js VERSION was read from the bundle (like Wappalyzer)",
          nextjs.get("version"), "15.5.28")
    check("the Next.js version cites the file it was proven in",
          "webpack-cafef00d" in (nextjs.get("proof_url") or ""))
    check("the Next.js version carries a copy-paste proof snippet",
          "15.5.28" in (nextjs.get("proof_snippet") or ""))
    jq = next((l for l in libraries if l["library"] == "jquery"), {})
    check("jQuery's version proof names the vendor file",
          "vendor.js" in (jq.get("proof_url") or ""))
    # The reported miss: Bootstrap 3.1.1, disclosed only in a CSS banner.
    bs = next((l for l in libraries if l["library"] == "bootstrap"), {})
    check("Bootstrap was fingerprinted from the CSS banner", bool(bs))
    check("   at the version in the banner", bs.get("version"), "3.1.1")
    check("   citing the .css file as proof",
          "bootstrap.min.css" in (bs.get("proof_url") or ""))
    check("   and is flagged OUTDATED against the latest release",
          bs.get("outdated"), True)
    check("   carrying the latest version for the report",
          bs.get("latest"), "5.3.3")
    check("jQuery 3.3.1 is flagged outdated against 3.7.1",
          jq.get("outdated"), True)
    check("no error was raised during the run",
          result_box.get("error", ""), "")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
