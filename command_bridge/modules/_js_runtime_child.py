"""Headless-browser version probe — runs as its OWN process.

The JS Investigator runs on a Qt worker thread, and Playwright's sync API is
fragile off the main thread on some installs (it was raising AttributeError on
a user's Kali while working fine elsewhere). Running the browser in a separate
process gives it a clean main thread and its own event loop, which avoids every
threading / greenlet / signal-handler quirk.

Contract: argv[1] is a JSON file with {url, headers, cookies, exprs,
timeout_ms}. It prints ONE JSON object to stdout — {library: version, …} on
success, or {"__error__": "<message>"} on failure — and nothing else that
matters (the parent reads the last JSON line). It is standalone: it imports
only the stdlib and Playwright, never command_bridge.
"""

import json
import sys
from urllib.parse import urlparse


def main():
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception as exc:                               # noqa: BLE001
        print(json.dumps({"__error__": f"config: {exc}"}))
        return

    url = cfg.get("url") or ""
    headers = cfg.get("headers") or {}
    cookies = cfg.get("cookies") or {}
    exprs = cfg.get("exprs") or {}
    timeout_ms = int(cfg.get("timeout_ms") or 25000)
    host = urlparse(url).hostname or ""
    found = {}

    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=["--no-sandbox"])
            try:
                context = browser.new_context(
                    ignore_https_errors=True,
                    extra_http_headers={str(k): str(v)
                                        for k, v in headers.items()}
                    if headers else None)
                if cookies:
                    try:
                        context.add_cookies(
                            [{"name": str(n), "value": str(v),
                              "domain": host, "path": "/"}
                             for n, v in cookies.items()])
                    except Exception:                      # noqa: BLE001
                        pass
                page = context.new_page()
                page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                try:
                    page.wait_for_timeout(600)
                except Exception:                          # noqa: BLE001
                    pass
                for lib, expr in exprs.items():
                    try:
                        val = page.evaluate(
                            "(() => { try { return (" + expr
                            + "); } catch (e) { return null; } })()")
                    except Exception:                      # noqa: BLE001
                        val = None
                    if val:
                        s = str(val).strip()
                        if s and s.lower() not in ("true", "false"):
                            found[lib] = s
            finally:
                browser.close()
    except Exception as exc:                               # noqa: BLE001
        print(json.dumps({"__error__": f"{type(exc).__name__}: {exc}"}))
        return

    print(json.dumps(found))


if __name__ == "__main__":
    main()
