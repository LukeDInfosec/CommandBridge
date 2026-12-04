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
    SCRIPT_SRC_RE, JS_REF_RE, HREF_RE, CSS_LINK_RE, CSS_REF_RE,
    _registrable_domain, _ctx, _UA,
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
DETECT_SLICE_PER_FILE = 1_000_000


class _InvestigatorWorker(QObject):
    progress = pyqtSignal(str)
    finished = pyqtSignal(dict)

    def __init__(self, target, focus_library=None, use_osv=True,
                 headers=None, cookies=None, authconfig=None,
                 runtime=True):
        super().__init__()
        self.target = target.rstrip("/")
        self.focus = (focus_library or "").strip().lower() or None
        self.use_osv = use_osv
        # Auth: operator headers/cookies now, plus whatever the scanner's
        # authenticated session (authconfig) earns when login runs in-thread.
        self.headers = dict(headers or {})
        self.cookies = dict(cookies or {})
        self.authconfig = authconfig
        self.auth_label = "unauthenticated"
        self.runtime = runtime
        p = urlparse(target if "://" in target else "http://" + target)
        self.scheme = p.scheme or "http"
        self.base_host = p.netloc
        self.base_domain = _registrable_domain(p.hostname or "")

    # ── HTTP ─────────────────────────────────────────────────────────────────
    def _request_headers(self):
        h = {"User-Agent": _UA}
        h.update(self.headers or {})
        if self.cookies:
            jar = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            # Respect an explicit Cookie header the operator set.
            if not any(k.lower() == "cookie" for k in h):
                h["Cookie"] = jar
        return h

    def _get(self, url, max_bytes=MAX_JS_BYTES, timeout=12):
        try:
            req = _urlrequest.Request(url, headers=self._request_headers())
            with _urlrequest.urlopen(req, timeout=timeout, context=_ctx()) as r:
                ct = r.headers.get("Content-Type", "")
                body = r.read(max_bytes).decode("utf-8", errors="replace")
                return r.status, ct, body
        except Exception:
            return None, "", ""

    # ── authentication ────────────────────────────────────────────────────────
    def _authenticate(self):
        """Run the scanner's authenticated session (if configured), in-thread,
        and fold the cookies/headers it earns into this run. Never raises."""
        cfg = self.authconfig
        if cfg is None or getattr(cfg, "strategy", "none") == "none":
            return
        try:
            from command_bridge.modules.scanner.session import Authenticator
            import requests
            auth = Authenticator(cfg, report=lambda m: self.progress.emit(
                f"    [auth] {m}\n"))
            ok = auth.login()
            try:
                jar = requests.utils.dict_from_cookiejar(auth.session.cookies)
            except Exception:                       # noqa: BLE001
                jar = {}
            self.cookies.update(jar or {})
            for k, v in (auth.session.headers or {}).items():
                if k.lower() in ("authorization",) or k.lower().startswith("x-"):
                    self.headers[k] = v
            if ok and (jar or auth.session.headers.get("Authorization")):
                self.auth_label = "authenticated"
                self.progress.emit("    [auth] session established — crawling "
                                    "and probing as the logged-in user.\n")
            else:
                self.progress.emit("    [auth] login did not confirm; "
                                    "continuing unauthenticated.\n")
        except Exception as exc:                    # noqa: BLE001
            self.progress.emit(f"    [auth] could not authenticate "
                               f"({type(exc).__name__}); continuing "
                               f"unauthenticated.\n")

    def _same_site(self, host):
        return host and (host == self.base_host
                         or _registrable_domain(host) == self.base_domain)

    # ── spider: pages in scope → every JS / CSS URL they reference ───────────
    def _spider(self):
        start = self.target if "://" in self.target else f"{self.scheme}://{self.target}"
        queue, visited, assets, pages = [(start, 0)], set(), set(), 0
        # Version banners also appear inline in the HTML pages themselves, so
        # detection is run opportunistically over each page body as it is
        # crawled; the hits are merged in run().
        self._inline_hits = []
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
                assets.add(urljoin(url, m.group(1)))
            for m in JS_REF_RE.finditer(body):
                assets.add(urljoin(url, m.group(1)))
            # Stylesheets — this is where Bootstrap/Font Awesome/etc. disclose
            # their version when the .js is absent or unversioned.
            for m in CSS_LINK_RE.finditer(body):
                assets.add(urljoin(url, m.group(1)))
            for m in CSS_REF_RE.finditer(body):
                assets.add(urljoin(url, m.group(1)))
            # Banners disclosed directly in the HTML (inline comments, a
            # generator meta tag, a versioned path in the markup).
            try:
                for hit in db.detect_detailed(url, body[:DETECT_SLICE_PER_FILE]):
                    self._inline_hits.append(hit)
            except Exception:                              # noqa: BLE001
                pass
            if depth < MAX_DEPTH:
                for m in HREF_RE.finditer(body):
                    nxt = urljoin(url, m.group(1))
                    h = urlparse(nxt).hostname
                    # Crawl pages in scope only; assets from anywhere are still
                    # collected (they are the app's attack surface).
                    if nxt.startswith("http") and self._same_site(h) \
                            and nxt not in visited:
                        queue.append((nxt, depth + 1))

        def _is_asset(u):
            path = urlparse(u).path.lower()
            return (".js" in path or path.endswith(".js")
                    or ".css" in path or path.endswith(".css"))
        return sorted({u for u in assets if _is_asset(u)})

    # ── run ──────────────────────────────────────────────────────────────────
    def run(self):
        result = {"libraries": [], "error": ""}
        try:
            # Authenticate first, so the crawl and the runtime probe both see
            # the post-login bundles and functionality.
            self._authenticate()
            if self.auth_label == "unauthenticated" and \
                    (self.headers or self.cookies):
                self.auth_label = "authenticated (operator-supplied session)"
            result["auth_scope"] = self.auth_label
            self.progress.emit(f"[i] Scope: {self.auth_label}.\n")

            self.progress.emit("[*] Spidering the target for JavaScript "
                               "(in scope only)…\n")
            js_urls = self._spider()[:MAX_JS_FILES]
            self.progress.emit(f"[i] {len(js_urls)} JavaScript file(s) "
                               f"referenced.\n")
            if not js_urls:
                self.progress.emit("[i] No crawlable .js files — relying on "
                                   "the runtime version check below.\n")

            # Fetch each file; detect libraries; accumulate the app's own JS
            # for the investigation grep.
            detected = {}            # library -> set(versions)
            where = {}               # (library,version) -> example url
            proof = {}               # (library,version) -> {url, snippet}
            app_js_parts = []
            app_js_bytes = 0
            budget_hit = False
            for i, url in enumerate(js_urls, 1):
                status, ct, body = self._get(url)
                if not body:
                    continue
                is_css = (".css" in urlparse(url).path.lower()
                          or "css" in (ct or "").lower())
                # Only JavaScript feeds the sink-usage grep; a stylesheet is
                # scanned for its version banner but has no JS sinks. Keep only
                # a bounded slice of each JS file, and stop growing the corpus
                # once the total budget is reached.
                if not budget_hit and not is_css:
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
                    # backtracking (the gaps in each detector are bounded, so
                    # this is linear and safe).
                    for hit in db.detect_detailed(
                            url, body[:DETECT_SLICE_PER_FILE]):
                        lib, ver = hit["library"], hit["version"]
                        detected.setdefault(lib, set()).add(ver)
                        where.setdefault((lib, ver), url)
                        # Keep the strongest proof: a content match (with a
                        # source snippet) beats a URL/filename-only match.
                        key = (lib, ver)
                        have = proof.get(key)
                        if have is None or (hit["where"] == "content"
                                            and have.get("where") != "content"):
                            proof[key] = {"url": hit["proof_url"],
                                          "snippet": hit["snippet"],
                                          "where": hit["where"]}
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

            # Merge version banners found inline in the crawled HTML pages.
            for hit in getattr(self, "_inline_hits", []):
                lib, ver = hit["library"], hit["version"]
                detected.setdefault(lib, set()).add(ver)
                where.setdefault((lib, ver), hit.get("proof_url", self.target))
                key = (lib, ver)
                have = proof.get(key)
                if have is None or (hit["where"] == "content"
                                    and have.get("where") != "content"):
                    proof[key] = {"url": hit.get("proof_url", ""),
                                  "snippet": hit.get("snippet", ""),
                                  "where": hit.get("where", "content")}

            # ── runtime version probe (the Wappalyzer-style ground truth) ──
            # Read window.<lib>.version etc. from the live, authenticated page.
            # Fills in versions the static crawl could not determine (Next.js
            # is the headline case), corroborates ones it did, and can catch a
            # library the crawl missed entirely. Degrades to nothing when the
            # headless browser is unavailable.
            runtime_versions = {}
            if self.runtime:
                try:
                    from command_bridge.modules import js_runtime
                    landing = (self.target if "://" in self.target
                               else f"{self.scheme}://{self.target}")
                    self.progress.emit(
                        "[*] Reading library versions from the running page "
                        "(runtime check)…\n")
                    runtime_versions = js_runtime.probe_versions(
                        landing, headers=self.headers, cookies=self.cookies,
                        library_ids=None, report=self.progress.emit) or {}
                except Exception as exc:            # noqa: BLE001
                    self.progress.emit(f"    [i] runtime check skipped "
                                       f"({type(exc).__name__}).\n")
            for lib, ver in runtime_versions.items():
                if not ver:
                    continue
                detected.setdefault(lib, set()).add(ver)
                where.setdefault((lib, ver), f"{self.target} (runtime)")
                proof.setdefault((lib, ver), {
                    "url": landing if self.runtime else self.target,
                    "snippet": f"window/runtime → {db.RUNTIME_PROBES.get(lib, '')}"
                               f"  ⇒  \"{ver}\"",
                    "where": "runtime"})
                self.progress.emit(
                    f"    [runtime] {lib} = {ver} (read from the live page)\n")

            # If a real version was found for a library anywhere, drop the
            # presence-only (empty) hit for it — otherwise a framework detected
            # in one chunk without a version and in another WITH one would be
            # listed twice (once as "version not determined").
            for _lib, _vers in detected.items():
                if len(_vers) > 1:
                    _vers.discard("")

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
                # The current release, once per library, to decide 'outdated'.
                latest = db.latest_version(lib)
                version_count = len([v for v in detected[lib] if v])
                for ver in sorted(detected[lib], key=_safe_vtuple):
                    try:
                        entry = self._assess(
                            lib, ver, where.get((lib, ver), ""), app_js)
                        pr = proof.get((lib, ver)) or {}
                        entry["proof_url"] = pr.get("url", "")
                        entry["proof_snippet"] = pr.get("snippet", "")
                        entry["proof_where"] = pr.get("where", "")
                        entry["auth_scope"] = self.auth_label
                        entry["pages_crawled"] = len(js_urls)
                        entry["latest"] = latest
                        entry["outdated"] = bool(ver) and db.is_outdated(
                            ver, latest)
                        # How many distinct versions of this library we saw —
                        # drives the "Multiple versions found" reporting.
                        entry["sibling_versions"] = version_count
                        libraries.append(entry)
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

    def _jsinv_auth(self, scope=None):
        """Collect auth for the run, on the GUI thread, as plain data.

        `scope` is one of _JSINV_SCOPES (or None = behave as before, using
        whatever is configured). Returns (headers, cookies, authconfig). The
        authconfig (if any) is the scanner's AuthConfig built from the Active
        Scan tab — the worker runs the actual login in its own thread, so no
        network happens here. Reading the widgets must happen on the GUI
        thread, which is why it is done here.
        """
        headers, cookies, authconfig = {}, {}, None
        want_headers = scope is None or "header/cookie" in (scope or "")
        want_login = scope is None or "Active Scan" in (scope or "")
        if scope and scope.startswith("Unauthenticated"):
            return {}, {}, None
        # Operator header/cookie box (shared with Coffee Break).
        if want_headers:
            try:
                from command_bridge.modules import header_injection
                text = self.headers_input.toPlainText()
                headers = dict(header_injection.parse(text))
            except Exception:                               # noqa: BLE001
                headers = {}
            # A Cookie: header in that box doubles as the session cookies.
            for k in list(headers):
                if k.lower() == "cookie":
                    for part in headers[k].split(";"):
                        if "=" in part:
                            n, _, v = part.partition("=")
                            cookies[n.strip()] = v.strip()
        # The Active Scan tab's auth, reused verbatim when it is set to log in.
        try:
            mode_combo = getattr(self, "as_auth_mode", None)
            mode = mode_combo.currentData() if mode_combo is not None else "none"
            if want_login and mode and mode != "none":
                from command_bridge.modules.scanner.session import AuthConfig
                from command_bridge.ui.tabs_scan import (_parse_cookies,
                                                         _parse_headers)
                authconfig = AuthConfig(
                    mode,
                    login_url=self.as_login_url.text().strip(),
                    username=self.as_username.text().strip(),
                    password=self.as_password.text(),
                    check_url=self.as_check_url.text().strip(),
                    logged_in_signature=self.as_signature.text().strip(),
                    cookies=_parse_cookies(self.as_cookies.text()),
                    headers=_parse_headers(self.as_headers.text()),
                    name=self.as_username.text().strip() or "user")
        except Exception:                                   # noqa: BLE001
            authconfig = None
        return headers, cookies, authconfig

    #: The scope options offered when Investigate is clicked.
    _JSINV_SCOPES = ("Unauthenticated (anonymous)",
                     "Authenticated — use the header/cookie box",
                     "Authenticated — use the Active Scan login")

    def _run_js_investigator_from_ui(self):
        """Read the library combo, ASK which auth scope to run as, and start."""
        from PyQt6.QtWidgets import QInputDialog
        choice = ""
        combo = getattr(self, "jsinv_combo", None)
        if combo is not None:
            choice = combo.currentText().strip()
        focus = None if (not choice or choice.lower() == "all libraries") \
            else choice.lower()

        # Decide the default scope from what is actually configured.
        default_idx = 0
        try:
            mode = getattr(self, "as_auth_mode", None)
            if mode is not None and mode.currentData() not in (None, "none"):
                default_idx = 2
            elif self.headers_input.toPlainText().strip():
                default_idx = 1
        except Exception:                                   # noqa: BLE001
            pass

        scope, ok = QInputDialog.getItem(
            self, "JS Investigator — scope",
            "Run the investigation as:\n\n"
            "An app often serves different JavaScript — and different "
            "functionality — once logged in. Pick the perspective to test.",
            list(self._JSINV_SCOPES), default_idx, False)
        if not ok:
            return
        self.run_js_investigator(focus_library=focus, scope=scope)

    def run_js_investigator(self, focus_library=None, scope=None):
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

        headers, cookies, authconfig = self._jsinv_auth(scope)
        worker = _InvestigatorWorker(
            self.target, focus_library=focus_library,
            headers=headers, cookies=cookies, authconfig=authconfig)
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

        # Group every detected version under its library so multiple versions
        # of the same library are reported together.
        by_lib = {}
        for lib in libs:
            by_lib.setdefault(lib["library"], []).append(lib)

        def _reportable(e):
            # The point of the tool: outdated and/or vulnerable only. A library
            # on its latest release with no CVEs is NOT reported. A version we
            # could not judge (unknown version, or npm unreachable) is surfaced
            # as review rather than silently dropped.
            if e.get("note"):
                return True                      # presence-only: can't judge
            if e.get("vulns"):
                return True
            if e.get("outdated"):
                return True
            if e.get("version") and not e.get("latest"):
                return True                      # latest unknown → surface it
            return False

        reported = []        # entries that make the report
        up_to_date = []      # current & clean, mentioned but not reported
        for library, entries in sorted(by_lib.items()):
            latest = next((e.get("latest") for e in entries
                           if e.get("latest")), "")
            versions = [e for e in entries if e.get("version")]
            multi = len({e["version"] for e in versions}) > 1

            header = f"\n{'─' * 70}\n[*] {library}"
            if latest:
                header += f"   (latest release: {latest})"
            self.console.append_ansi(header + "\n")

            if multi:
                # The case the user asked for explicitly: more than one version
                # of the same library is present. List each with its source.
                self.console.append_ansi(
                    f"    [!] Multiple versions of {library} found "
                    f"({len({e['version'] for e in versions})}):\n")
                for i, e in enumerate(sorted(
                        versions, key=lambda x: x["version"]), 1):
                    src = ("Console/runtime" if e.get("proof_where") == "runtime"
                           else "File")
                    self.console.append_ansi(
                        f"        #{i}  {e['version']}  —  {src}: "
                        f"{e.get('proof_url', '')}\n")
                    if e.get("proof_snippet"):
                        self.console.append_ansi(
                            f"              {e['proof_snippet']}\n")

            for e in sorted(entries, key=lambda x: x.get("version") or ""):
                self._jsinv_report_entry(e, _tag, reported, up_to_date)

        # The copy-paste summary table for the report.
        self._jsinv_print_table(reported)

        scope = libs[0].get("auth_scope", "unknown")
        if up_to_date:
            names = ", ".join(sorted({f"{e['library']} {e['version']}"
                                      for e in up_to_date}))
            self.console.append_ansi(
                f"[i] On the latest release, not reported: {names}.\n")
        self.console.append_ansi(
            f"[i] Scope: {scope}. {len(reported)} outdated/vulnerable "
            f"version(s) reported.\n"
            f"[!] 'Not observed' means the vulnerable usage was not seen in "
            f"what was crawled — NOT confirmed safe. If the run was "
            f"unauthenticated, re-run with a session so post-login "
            f"functionality is covered. Confirm before reporting.\n"
            f"{'=' * 80}\n")

    def _jsinv_report_entry(self, lib, _tag, reported, up_to_date):
        """Print one library-version — only when outdated or vulnerable."""
        version_text = lib["version"] or "(version not determined)"
        latest = lib.get("latest", "")
        # Current & clean → one muted line, collected for the closing summary.
        if lib.get("version") and lib.get("latest") and not lib.get("outdated") \
                and not lib.get("vulns"):
            up_to_date.append(lib)
            self.console.append_ansi(
                f"    [✔] {version_text} is the latest release — not "
                f"reported.\n")
            return

        status = "OUTDATED" if lib.get("outdated") else ""
        line = f"    {version_text}"
        if status:
            line += f"  [{status}"
            line += f", latest {latest}]" if latest else "]"
        self.console.append_ansi(line + "\n")

        if lib.get("version") and lib.get("proof_url"):
            src = ("Console/runtime" if lib.get("proof_where") == "runtime"
                   else "File")
            self.console.append_ansi(
                f"    [PROOF]  cite this in the report:\n"
                f"             {src}: {lib['proof_url']}\n")
            if lib.get("proof_snippet") and \
                    lib.get("proof_where") in ("content", "runtime"):
                self.console.append_ansi(
                    f"             {lib['proof_snippet']}\n")

        if lib.get("version"):
            try:
                links = db.advisory_links(lib["library"], lib["version"])
                self.console.append_ansi(
                    "    [LINKS]  cross-check the full advisory list "
                    "(OSV can lag these):\n")
                for label, url in links:
                    self.console.append_ansi(f"             {label}: {url}\n")
            except Exception:                               # noqa: BLE001
                pass

        if lib.get("note"):
            self.console.append_ansi(f"    [REVIEW]  {lib['note']}\n")
            reported.append(lib)
            return

        reported.append(lib)
        if not lib["vulns"]:
            self.console.append_ansi(
                "    [REVIEW]  Outdated, but the live OSV query returned no "
                "CVE for this version — confirm against the links above "
                "(OSV may lag the vendor databases).\n")
            return

        for v in sorted(lib["vulns"],
                        key=lambda x: {"CRITICAL": 0, "HIGH": 1,
                                       "MEDIUM": 2, "LOW": 3}.get(
                                           x["severity"], 2)):
            ids = ", ".join(v["cves"]) if v["cves"] else "(advisory)"
            vtype = db.cve_type(v.get("summary", ""))
            self.console.append_ansi(
                f"\n  {_tag.get(v['severity'], '[MEDIUM]')}  {ids}"
                + (f"  ({vtype})" if vtype else "") + f"  [{v['source']}]\n")
            if v["summary"]:
                self.console.append_ansi(f"           {v['summary']}\n")
            if v["verdict"] == "likely":
                self.console.append_ansi(
                    "  [✖] LIKELY APPLIES — the vulnerable usage was found in "
                    "this app's JavaScript.\n")
                for ev in v["evidence"][:3]:
                    self.console.append_ansi(f"           ↳ …{ev}…\n")
            elif v["verdict"] == "not_observed":
                pages = lib.get("pages_crawled", 0)
                scope = lib.get("auth_scope", "unknown scope")
                self.console.append_ansi(
                    f"  [REVIEW]  Vulnerable version present; the usage was "
                    f"NOT seen in the {pages} page(s) crawled ({scope}) — NOT "
                    f"a clean result. Authenticated-only functionality may "
                    f"still use it.\n")

    #: Report-friendly display names where simple capitalisation is wrong.
    _JSINV_DISPLAY = {
        "jquery": "jQuery", "jquery-ui": "jQuery UI",
        "jquery-migrate": "jQuery Migrate", "next.js": "Next.js",
        "nuxt": "Nuxt", "angularjs": "AngularJS", "angular": "Angular",
        "react": "React", "react-dom": "React DOM", "vue": "Vue",
        "lodash": "Lodash", "underscore": "Underscore.js",
        "handlebars": "Handlebars", "moment": "Moment.js", "d3": "D3.js",
        "three.js": "Three.js", "chart.js": "Chart.js", "video.js": "Video.js",
        "dompurify": "DOMPurify", "ckeditor": "CKEditor", "tinymce": "TinyMCE",
        "mootools": "MooTools", "gsap": "GSAP", "rxjs": "RxJS",
        "font-awesome": "Font Awesome", "bulma": "Bulma",
        "foundation-sites": "Foundation", "animate.css": "Animate.css",
        "normalize.css": "normalize.css", "tailwindcss": "Tailwind CSS",
        "core-js": "core-js", "dayjs": "Day.js", "swiper": "Swiper",
        "highcharts": "Highcharts", "leaflet": "Leaflet", "popper": "Popper.js",
        "select2": "Select2", "backbone": "Backbone.js", "knockout": "Knockout",
        "ember": "Ember.js", "preact": "Preact", "svelte": "Svelte",
        "remix": "Remix", "redux": "Redux", "axios": "Axios",
        "bootstrap": "Bootstrap", "prototype": "Prototype",
    }

    def _jsinv_pretty(self, library):
        """Report-friendly library name ('jquery' → 'jQuery')."""
        if library in self._JSINV_DISPLAY:
            return self._JSINV_DISPLAY[library]
        return library[:1].upper() + library[1:] if library else library

    def _jsinv_print_table(self, reported):
        """Per-library summary blocks for the report: a header naming the
        vulnerable software and its latest release, then one line per CVE."""
        # Group by (library, detected version) so each version is its own block.
        groups = {}
        order = []
        for e in reported:
            key = (e["library"], e.get("version") or "unknown")
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(e)

        if not reported:
            self.console.append_ansi(
                "\n[i] No outdated or vulnerable JavaScript libraries to "
                "report — every detected library is on its latest release "
                "with no known CVEs.\n")
            return

        self.console.append_ansi(
            "\n" + "=" * 80 + "\n[*] Outdated / Vulnerable JavaScript "
            "Libraries — summary (copy into your report)\n" + "=" * 80 + "\n")

        for (lib, ver) in order:
            entries = groups[(lib, ver)]
            latest = next((e.get("latest") for e in entries
                           if e.get("latest")), "") or "unknown"
            endpoint = next((e.get("proof_url") for e in entries
                             if e.get("proof_url")), "")
            where = next((e.get("proof_where") for e in entries
                          if e.get("proof_url")), "")
            endpoint_label = endpoint
            if where == "runtime":
                endpoint_label = f"{endpoint}  (read live via console)"

            self.console.append_ansi(
                f"\nVulnerable Software: {self._jsinv_pretty(lib)} V{ver}\n"
                f"Latest Version: {latest}\n"
                f"Detected Endpoint: {endpoint_label}\n\n")

            # One line per UNIQUE CVE. OSV returns overlapping advisories (one
            # record lists CVE-2021-41182/41183/41184 together, and there are
            # standalone records for 41183 and 41184), which otherwise repeats
            # the same CVE. Collapse to each distinct id once, keeping the most
            # specific vulnerability type seen for it.
            cve_types = {}          # cve id -> type (insertion ordered)
            advisory_rows = []      # advisories with no CVE id of their own
            for e in entries:
                for v in (e.get("vulns") or []):
                    vtype = db.cve_type(v.get("summary", "")) or "see advisory"
                    ids = [c for c in (v.get("cves") or []) if c]
                    if not ids:
                        advisory_rows.append(vtype)
                        continue
                    for cid in ids:
                        if cid not in cve_types or (
                                cve_types[cid] == "see advisory"
                                and vtype != "see advisory"):
                            cve_types[cid] = vtype
            printed_any = False
            for cid, vtype in cve_types.items():
                self.console.append_ansi(f"{cid} | {vtype} |\n")
                printed_any = True
            for vtype in advisory_rows:
                self.console.append_ansi(f"(advisory) | {vtype} |\n")
                printed_any = True
            if not printed_any:
                note = ("version not determined" if ver == "unknown"
                        else "Outdated — no known CVE from the live query; "
                             "cross-check the reference below")
                self.console.append_ansi(f"— | {note} |\n")

            # References belong to THIS library — kept inside the block, above
            # the divider that closes it, so they can't read as the next one's.
            try:
                links = dict(db.advisory_links(lib, ver))
                if links.get("Snyk"):
                    self.console.append_ansi(
                        f"\nSnyk Reference: {links['Snyk']}\n")
                if links.get("OSV"):
                    self.console.append_ansi(
                        f"OSV Reference:  {links['OSV']}\n")
            except Exception:                              # noqa: BLE001
                pass
            # The divider CLOSES this block, so the next library starts clean.
            self.console.append_ansi("\n" + "=" * 80 + "\n")
