"""JS Investigator — crawl a site in scope, fingerprint JS libraries, load
their CVEs (bundled + live OSV), and investigate whether each actually applies.

The flow a tester would otherwise do by hand:
  1. spider the app (same registrable domain only — never off-scope),
  2. collect every JavaScript file it references,
  3. fingerprint the libraries and versions,
  4. pull the CVEs for each version (bundled offline set + OSV.dev),
  5. for each CVE, check whether the *vulnerable usage* is present in the
     app's own JavaScript, so a finding reads "vulnerable version AND the
     sink is used here (likely applies)" vs "vulnerable version but the sink
     is not observed (review manually)".

This is a heuristic aid, not proof: pattern-matching the app's JS tells you
where to look, and for the uncurated cases it still surfaces the CVE and its
trigger condition for a manual check.
"""

from __future__ import annotations

from urllib.parse import urlparse, urljoin

from PyQt6.QtCore import QObject, QThread, Qt, pyqtSignal
from PyQt6.QtWidgets import QMessageBox

from command_bridge.modules import js_vuln_db as db
from command_bridge.modules.js_analysis import (
    SCRIPT_SRC_RE, JS_REF_RE, HREF_RE, _registrable_domain, _ctx, _UA,
)
from urllib import request as _urlrequest

MAX_PAGES = 40
MAX_DEPTH = 2
MAX_JS_FILES = 200
MAX_JS_BYTES = 3_000_000

# Memory guards. A Next.js (or any webpack) app references dozens of large
# minified chunks; concatenating all of them and running the investigation
# regexes over the result was exhausting memory and the OS was killing the
# process — the app appeared to "crash a few seconds in". So the investigation
# corpus is bounded: a slice of each file (the library banners and most sink
# usages are near the top, and a slice is enough to grep), and a hard ceiling
# on the total kept in memory at once.
INVESTIGATE_SLICE_PER_FILE = 600_000      # bytes of each JS file kept to grep
INVESTIGATE_TOTAL_BUDGET = 12_000_000     # bytes of app JS kept in total
# Library banners and version markers sit near the top of a file, so detection
# runs over a smaller slice than the investigation grep — this keeps total
# detection time low on a site with many large chunks.
DETECT_SLICE_PER_FILE = 300_000


class _InvestigatorWorker(QObject):
    progress = pyqtSignal(str)
    finished = pyqtSignal(dict)

    def __init__(self, target, focus_library=None, use_osv=True):
        super().__init__()
        self.target = target.rstrip("/")
        self.focus = (focus_library or "").strip().lower() or None
        self.use_osv = use_osv
        p = urlparse(target if "://" in target else "http://" + target)
        self.scheme = p.scheme or "http"
        self.base_host = p.netloc
        self.base_domain = _registrable_domain(p.hostname or "")

    # ── HTTP ─────────────────────────────────────────────────────────────────
    def _get(self, url, max_bytes=MAX_JS_BYTES, timeout=12):
        try:
            req = _urlrequest.Request(url, headers={"User-Agent": _UA})
            with _urlrequest.urlopen(req, timeout=timeout, context=_ctx()) as r:
                ct = r.headers.get("Content-Type", "")
                body = r.read(max_bytes).decode("utf-8", errors="replace")
                return r.status, ct, body
        except Exception:
            return None, "", ""

    def _same_site(self, host):
        return host and (host == self.base_host
                         or _registrable_domain(host) == self.base_domain)

    # ── spider: pages in scope → every JS URL they reference ─────────────────
    def _spider(self):
        start = self.target if "://" in self.target else f"{self.scheme}://{self.target}"
        queue, visited, js_urls, pages = [(start, 0)], set(), set(), 0
        while queue and pages < MAX_PAGES:
            url, depth = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)
            status, ct, body = self._get(url, max_bytes=1_500_000)
            if not body or "html" not in (ct or "").lower():
                continue
            pages += 1
            self.progress.emit(f"    [crawl {pages}/{MAX_PAGES}] {url}\n")
            for m in SCRIPT_SRC_RE.finditer(body):
                js_urls.add(urljoin(url, m.group(1)))
            for m in JS_REF_RE.finditer(body):
                js_urls.add(urljoin(url, m.group(1)))
            if depth < MAX_DEPTH:
                for m in HREF_RE.finditer(body):
                    nxt = urljoin(url, m.group(1))
                    h = urlparse(nxt).hostname
                    # Crawl pages in scope only; JS from anywhere is still
                    # collected (it is the app's attack surface).
                    if nxt.startswith("http") and self._same_site(h) \
                            and nxt not in visited:
                        queue.append((nxt, depth + 1))
        return sorted({u for u in js_urls
                       if ".js" in urlparse(u).path.lower()
                       or u.lower().endswith(".js")})

    # ── run ──────────────────────────────────────────────────────────────────
    def run(self):
        result = {"libraries": [], "error": ""}
        try:
            self.progress.emit("[*] Spidering the target for JavaScript "
                               "(in scope only)…\n")
            js_urls = self._spider()[:MAX_JS_FILES]
            self.progress.emit(f"[i] {len(js_urls)} JavaScript file(s) "
                               f"referenced.\n")
            if not js_urls:
                self.finished.emit(result)
                return

            # Fetch each file; detect libraries; accumulate the app's own JS
            # for the investigation grep.
            detected = {}            # library -> set(versions)
            where = {}               # (library,version) -> example url
            app_js_parts = []
            app_js_bytes = 0
            budget_hit = False
            for i, url in enumerate(js_urls, 1):
                status, ct, body = self._get(url)
                if not body:
                    continue
                # Keep only a bounded slice of each file, and stop growing the
                # corpus once the total budget is reached — detection has
                # already run on every file; only the grep corpus is capped.
                if not budget_hit:
                    slice_ = body[:INVESTIGATE_SLICE_PER_FILE]
                    if app_js_bytes + len(slice_) > INVESTIGATE_TOTAL_BUDGET:
                        slice_ = slice_[:max(
                            0, INVESTIGATE_TOTAL_BUDGET - app_js_bytes)]
                        budget_hit = True
                    if slice_:
                        app_js_parts.append(slice_)
                        app_js_bytes += len(slice_)
                try:
                    # Detect over a bounded slice: library banners and VERSION
                    # markers sit near the top, and running the detector regexes
                    # over a multi-MB minified chunk risks pathological
                    # backtracking.
                    for lib, ver in db.detect(
                            url, body[:DETECT_SLICE_PER_FILE]):
                        detected.setdefault(lib, set()).add(ver)
                        where.setdefault((lib, ver), url)
                except Exception:
                    # A single unparseable file must never abort the run.
                    pass
                if i % 15 == 0 or i == len(js_urls):
                    self.progress.emit(f"    fetched {i}/{len(js_urls)}\n")
            if budget_hit:
                self.progress.emit(
                    "[i] Large app: capped the JavaScript analysed for the "
                    "usage check to keep memory bounded.\n")
            app_js = "\n".join(app_js_parts)
            app_js_parts = None      # release the parts before investigating

            if self.focus:
                detected = {k: v for k, v in detected.items()
                            if k == self.focus}
                if not detected:
                    self.progress.emit(
                        f"[i] '{self.focus}' was not detected on this target.\n")

            def _safe_vtuple(v):
                try:
                    return db.version_tuple(v)
                except Exception:
                    return ()

            libraries = []
            for lib in sorted(detected):
                for ver in sorted(detected[lib], key=_safe_vtuple):
                    try:
                        libraries.append(self._assess(
                            lib, ver, where.get((lib, ver), ""), app_js))
                    except Exception as e:                  # noqa: BLE001
                        # Never let one library's assessment take down the run.
                        self.progress.emit(
                            f"    [!] skipped {lib} {ver}: {e}\n")
            result["libraries"] = libraries
        except Exception as e:                              # noqa: BLE001
            result["error"] = str(e)
        self.finished.emit(result)

    def _assess(self, library, version, url, app_js):
        """Merge bundled + OSV vulns for a library version and investigate each."""
        # A presence-only detection (Next.js, Nuxt, SvelteKit, Remix …) has no
        # version from the client bundle, so there is nothing to look a CVE up
        # against. Report the framework as detected and say so, rather than
        # pretending it is clean.
        if not version:
            return {"library": library, "version": "", "url": url,
                    "vulns": [],
                    "note": "framework detected; version is not exposed in the "
                            "client bundle, so no CVE lookup was performed — "
                            "confirm the version from the server/package files."}
        vulns = {}
        for v in db.bundled_vulns(library, version):
            cid = v["cves"][0] if v["cves"] else v["summary"][:20]
            vulns[cid] = {
                "cves": list(v["cves"]), "severity": (v["severity"] or "").upper(),
                "summary": v["summary"], "invest": v["invest"], "source": "bundled",
            }
        if self.use_osv:
            pkg = db.OSV_PACKAGE.get(library)
            if pkg:
                for adv in db.osv_query(pkg, version):
                    cid = adv["cves"][0] if adv["cves"] else adv["id"]
                    if cid in vulns:
                        vulns[cid]["source"] = "bundled+osv"
                        continue
                    vulns[cid] = {
                        "cves": list(adv["cves"]),
                        "severity": adv["severity"],
                        "summary": adv["summary"], "invest": None,
                        "source": "osv",
                    }
        # Investigate each.
        for cid, v in vulns.items():
            verdict, hits = db.investigate(v["invest"], app_js) \
                if v["invest"] else ("manual", [])
            v["verdict"] = verdict
            v["evidence"] = hits
            v["condition"] = db.investigation_condition(v["invest"]) \
                if v["invest"] else ""
        return {"library": library, "version": version, "url": url,
                "vulns": list(vulns.values())}


class JsInvestigatorMixin:
    """Web → JS Investigator button handler."""

    def _run_js_investigator_from_ui(self):
        """Read the library combo and start the investigation."""
        choice = ""
        combo = getattr(self, "jsinv_combo", None)
        if combo is not None:
            choice = combo.currentText().strip()
        focus = None if (not choice or choice.lower() == "all libraries") \
            else choice.lower()
        self.run_js_investigator(focus_library=focus)

    def run_js_investigator(self, focus_library=None):
        if not getattr(self, "target", ""):
            self.show_themed_message(
                "No Target", "Set a target in the Target Setup tab first.",
                QMessageBox.Icon.Warning)
            return
        if getattr(self, "_jsinv_thread", None) is not None:
            self.console.append_ansi("[i] A JS investigation is already "
                                     "running.\n")
            return
        try:
            self.goto_tab("console")
        except Exception:
            pass
        self.console.append_ansi("\n" + "=" * 80 + "\n")
        self.console.append_ansi(
            f"[*] JS Investigator — {self.target}"
            + (f"  (focus: {focus_library})" if focus_library else "") + "\n")
        self.console.append_ansi("=" * 80 + "\n")

        worker = _InvestigatorWorker(self.target, focus_library=focus_library)
        thread = QThread()
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        # CRITICAL: the progress/finished slots touch GUI widgets, so they MUST
        # run on the main (GUI) thread. Connecting to a bound method of `self`
        # (a QObject that lives on the main thread) with an explicit
        # QueuedConnection guarantees that. The previous code connected
        # progress to a bare lambda, which has no receiver QObject — PyQt then
        # used a DIRECT connection and ran console.append_ansi() inside the
        # worker thread, mutating a QTextEdit off the GUI thread. That is
        # undefined behaviour and crashed the whole application mid-crawl.
        queued = Qt.ConnectionType.QueuedConnection
        worker.progress.connect(self._cb_jsinv_progress, queued)
        worker.finished.connect(self._on_js_investigator_done, queued)
        worker.finished.connect(thread.quit)
        # Tear the thread down only once it has actually finished, so the
        # QThread object is never garbage-collected while still running (a
        # separate "QThread: Destroyed while thread is still running" abort).
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._cb_jsinv_cleanup)
        self._jsinv_worker, self._jsinv_thread = worker, thread
        thread.start()

    def _cb_jsinv_progress(self, message):
        """Worker progress → console, always on the GUI thread."""
        try:
            self.console.append_ansi(message)
        except Exception:
            pass

    def _cb_jsinv_cleanup(self):
        """Drop references once the worker thread has fully finished."""
        self._jsinv_thread = None
        self._jsinv_worker = None

    def _on_js_investigator_done(self, result):
        # Runs on the GUI thread (queued). Do NOT wait on or null the thread
        # here — _cb_jsinv_cleanup does that when thread.finished fires, after
        # the thread has actually stopped.
        if result.get("error"):
            self.console.append_ansi(f"[!] JS investigation failed: "
                                     f"{result['error']}\n")
            return
        libs = result.get("libraries") or []
        if not libs:
            self.console.append_ansi(
                "[i] No known JavaScript libraries were fingerprinted "
                "(or none matched your focus).\n")
            return

        _tag = {"CRITICAL": "[CRITICAL]", "HIGH": "[HIGH]",
                "MEDIUM": "[MEDIUM]", "LOW": "[LOW]", "": "[MEDIUM]"}
        total_vulns = likely = 0
        for lib in libs:
            version_text = lib["version"] or "(version not determined)"
            self.console.append_ansi(
                f"\n{'─' * 70}\n[*] {lib['library']} {version_text}\n"
                f"    {lib['url']}\n")
            if lib.get("note"):
                self.console.append_ansi(f"    [REVIEW]  {lib['note']}\n")
                continue
            if not lib["vulns"]:
                self.console.append_ansi("    [✔] No known CVEs for this "
                                         "version.\n")
                continue
            for v in sorted(lib["vulns"],
                            key=lambda x: {"CRITICAL": 0, "HIGH": 1,
                                           "MEDIUM": 2, "LOW": 3}.get(
                                               x["severity"], 2)):
                total_vulns += 1
                ids = ", ".join(v["cves"]) if v["cves"] else "(advisory)"
                self.console.append_ansi(
                    f"\n  {_tag.get(v['severity'], '[MEDIUM]')}  {ids}"
                    f"  ({v['source']})\n")
                if v["summary"]:
                    self.console.append_ansi(f"           {v['summary']}\n")
                if v["verdict"] == "likely":
                    likely += 1
                    self.console.append_ansi(
                        f"  [✖] LIKELY APPLIES — the vulnerable usage was found "
                        f"in this app's JavaScript.\n")
                    if v["condition"]:
                        self.console.append_ansi(f"           Condition: "
                                                 f"{v['condition']}\n")
                    for ev in v["evidence"][:3]:
                        self.console.append_ansi(f"           ↳ …{ev}…\n")
                elif v["verdict"] == "not_observed":
                    self.console.append_ansi(
                        f"  [✔] Not observed — the vulnerable sink was not "
                        f"found in the app's JS; verify manually.\n")
                    if v["condition"]:
                        self.console.append_ansi(f"           Would apply if: "
                                                 f"{v['condition']}\n")
                else:
                    self.console.append_ansi(
                        f"  [REVIEW]  No auto-check for this one — review the "
                        f"advisory against the app manually.\n")
        self.console.append_ansi(
            f"\n{'=' * 80}\n[i] {len(libs)} library version(s), {total_vulns} "
            f"CVE(s); {likely} flagged as likely-applicable. These are "
            f"heuristics — confirm before reporting.\n{'=' * 80}\n")
