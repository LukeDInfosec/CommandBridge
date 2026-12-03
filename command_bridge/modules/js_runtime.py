"""Read JavaScript-library versions from the RUNNING page.

A static fetch cannot see a version that only exists after the page's JS has
executed — ``window.next.version`` is the example that started this. This loads
the target in a real headless browser (Playwright/Chromium, the same engine the
Active Scanner already uses) and evaluates the per-library accessor expressions
in ``js_vuln_db.RUNTIME_PROBES`` — exactly what a tester types into the console,
automated.

It is a FALLBACK and a corroboration step: when the crawl cannot determine a
version, or to confirm one, this provides the ground truth.

Authentication matters. A web app can serve different libraries, and expose
different functionality, once logged in. So the browser context is given the
operator's cookies and headers (harvested by the scanner's own authenticated
session when configured), which means the probe runs as the authenticated user
and sees the post-login bundles.

Everything here degrades safely: if Playwright is not installed, or the browser
cannot be launched or reach the target, it returns an empty result and the
caller keeps whatever the static pass found. It never raises into the caller.
"""

from __future__ import annotations

from urllib.parse import urlparse

from command_bridge.modules import js_vuln_db as db


def available():
    """True when the headless browser engine can be imported."""
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except Exception:               # noqa: BLE001
        return False


def _cookie_args(cookies, url):
    """Turn a {name: value} dict into Playwright add_cookies() entries."""
    host = urlparse(url).hostname or ""
    out = []
    for name, value in (cookies or {}).items():
        if not name:
            continue
        out.append({"name": str(name), "value": str(value),
                    "domain": host, "path": "/"})
    return out


def probe_versions(url, headers=None, cookies=None, library_ids=None,
                   timeout_ms=25000, report=None):
    """Return {library_id: version} read from the running page, or {}.

    url         : the page to load (the authenticated landing page is ideal).
    headers     : extra HTTP headers (Authorization, custom) for every request.
    cookies     : {name: value} session cookies to carry into the browser.
    library_ids : only probe these libraries; None probes every known accessor
                  (which also catches libraries the static crawl missed).
    report      : optional progress callback(str).
    """
    say = report or (lambda _l: None)
    exprs = db.runtime_probe_expressions(library_ids)
    if not exprs:
        return {}
    if not available():
        say("    [i] Headless browser (Playwright) not available — skipping "
            "the runtime version check. Install it to read window.<lib>."
            "version from the live page.\n")
        return {}

    found = {}
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=["--no-sandbox"])
            try:
                context = browser.new_context(
                    ignore_https_errors=True,
                    extra_http_headers={str(k): str(v)
                                        for k, v in (headers or {}).items()}
                    if headers else None,
                )
                cookie_args = _cookie_args(cookies, url)
                if cookie_args:
                    try:
                        context.add_cookies(cookie_args)
                    except Exception:               # noqa: BLE001
                        pass
                page = context.new_page()
                page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                # Give late framework bootstrapping a moment to attach globals.
                try:
                    page.wait_for_timeout(600)
                except Exception:                   # noqa: BLE001
                    pass
                for lib, expr in exprs.items():
                    try:
                        val = page.evaluate(
                            "(() => { try { return (" + expr
                            + "); } catch (e) { return null; } })()")
                    except Exception:               # noqa: BLE001
                        val = None
                    if val:
                        version = str(val).strip()
                        # A bare 'true'/'1' is presence, not a version string.
                        if version and version.lower() not in ("true", "false"):
                            found[lib] = version
            finally:
                browser.close()
    except Exception as exc:                        # noqa: BLE001
        say(f"    [i] Runtime version check could not run ({type(exc).__name__}"
            f"); keeping the static result.\n")
        return {}
    return found
